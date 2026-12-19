"""Localhost Browser UI Server for the SMTP Configuration Tester.

Serves a secure local web interface bound strictly to `127.0.0.1` that allows
testing SMTP credentials and sending welcome or custom emails to any recipient
address while reusing `smtp_tester.py` validation, TLS enforcement, and error
diagnostics without ever exposing SMTP passwords to the browser or logs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import smtp_tester

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
MAX_REQUEST_BYTES = 1_048_576  # 1 MiB
TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "index.html"
VALID_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")

STEP_NUMBERS: Dict[str, int] = {
    smtp_tester.STEP_LOAD_ENV: 1,
    smtp_tester.STEP_VALIDATE_CONFIG: 2,
    smtp_tester.STEP_CONNECT: 3,
    smtp_tester.STEP_SECURE: 4,
    smtp_tester.STEP_AUTH: 5,
    smtp_tester.STEP_SEND: 6,
}

PLACEHOLDER_VALUES = {
    "your-email@gmail.com",
    "your-app-password",
}


class StepTracker:
    """Collect step-by-step progress compatible with `smtp_tester` callbacks."""

    def __init__(self) -> None:
        self.steps: List[Dict[str, Any]] = []
        self._current_step: Optional[str] = None

    def on_step(self, step_label: str) -> None:
        self._current_step = step_label
        self.steps.append(
            {
                "step_num": STEP_NUMBERS.get(step_label, len(self.steps) + 1),
                "label": step_label,
                "status": "RUNNING",
            }
        )

    def on_status(self, status: str) -> None:
        if self.steps:
            self.steps[-1]["status"] = status

    def mark_failed(self, step_label: str) -> None:
        step_num = STEP_NUMBERS.get(step_label)
        if self.steps and self.steps[-1]["label"] == step_label:
            self.steps[-1]["status"] = "FAILED"
            return
        self.steps.append(
            {
                "step_num": step_num or (len(self.steps) + 1),
                "label": step_label,
                "status": "FAILED",
            }
        )


def serialize_error(err: smtp_tester.SMTPTesterError) -> Dict[str, Any]:
    """Serialize `SMTPTesterError` to JSON-safe structure."""
    return {
        "step": err.step,
        "error_type": err.error_type,
        "details": err.details,
        "troubleshooting": err.troubleshooting,
    }


def _resolve_smtp_config(
    payload: Dict[str, Any],
    tracker: StepTracker,
) -> smtp_tester.SMTPConfig:
    """Load configuration from `.env` and apply optional in-memory UI overrides."""
    use_override = bool(payload.get("use_override"))
    override_data = payload.get("smtp") if isinstance(payload.get("smtp"), dict) else {}

    tracker.on_step(smtp_tester.STEP_LOAD_ENV)
    env_values: Dict[str, str] = {}
    env_error: Optional[smtp_tester.SMTPTesterError] = None
    try:
        env_values = smtp_tester.load_env_file(allow_process_env=True)
    except smtp_tester.SMTPTesterError as exc:
        env_error = exc
        if not use_override:
            raise

    if use_override:
        merged = dict(env_values)
        field_map = {
            "host": "SMTP_HOST",
            "port": "SMTP_PORT",
            "encryption": "SMTP_ENCRYPTION",
            "username": "SMTP_USERNAME",
            "password": "SMTP_PASSWORD",
            "from_email": "SMTP_FROM_EMAIL",
            "from_name": "SMTP_FROM_NAME",
        }
        for json_key, env_key in field_map.items():
            val = override_data.get(json_key)
            if val is not None and str(val).strip() != "":
                merged[env_key] = str(val)

        if "TEST_RECIPIENT" not in merged:
            to_val = str(payload.get("to") or "").strip()
            first_rcpt = to_val.split(",")[0].strip() if to_val else ""
            if first_rcpt:
                merged["TEST_RECIPIENT"] = first_rcpt

        missing = [
            key
            for key in smtp_tester.REQUIRED_ENV_VARS
            if key not in merged or not str(merged[key]).strip()
        ]
        if missing:
            if env_error is not None:
                raise smtp_tester.SMTPTesterError(
                    step=smtp_tester.STEP_LOAD_ENV,
                    error_type="Missing SMTP override fields",
                    details=f"Required fields missing: {', '.join(missing)}.",
                    troubleshooting=[
                        "Fill in all SMTP override fields in the browser form, or configure '.env'.",
                    ],
                )
            raise env_error  # pragma: no cover
        env_values = merged

    tracker.on_status("SUCCESS")

    tracker.on_step(smtp_tester.STEP_VALIDATE_CONFIG)
    config = smtp_tester.validate_config(env_values)
    tracker.on_status("SUCCESS")
    return config


def execute_connection_test(payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """Run Steps 1-5 (load, validate, connect, TLS/SSL, auth) without sending mail."""
    tracker = StepTracker()
    client = None
    try:
        config = _resolve_smtp_config(payload, tracker)
        client, warning = smtp_tester.connect_and_secure(
            config,
            on_step=tracker.on_step,
            on_status=tracker.on_status,
        )
        smtp_tester.authenticate_smtp(
            client,
            config,
            on_step=tracker.on_step,
            on_status=tracker.on_status,
        )
        return HTTPStatus.OK, {
            "ok": True,
            "steps": tracker.steps,
            "warning": warning,
            "summary": {
                "host": config.host,
                "port": config.port,
                "encryption": config.encryption.value,
                "authentication": "SUCCESS",
            },
        }
    except smtp_tester.SMTPTesterError as err:
        tracker.mark_failed(err.step)
        return HTTPStatus.BAD_REQUEST, {
            "ok": False,
            "steps": tracker.steps,
            "error": serialize_error(err),
        }
    finally:
        smtp_tester.close_smtp_client(client)


def execute_send_email(payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """Run Steps 1-6 to authenticate and submit an email to browser-specified recipients."""
    tracker = StepTracker()
    client = None
    try:
        config = _resolve_smtp_config(payload, tracker)
        recipients = smtp_tester.validate_recipient_list(str(payload.get("to") or ""))
        template = str(payload.get("template") or "custom").strip().lower()

        if template == "welcome":
            message = smtp_tester.build_welcome_email(config, recipients=recipients)
            subject = str(message["Subject"])
        else:
            subject = str(payload.get("subject") or "")
            body = str(payload.get("body") or "")
            is_html = bool(payload.get("is_html"))
            message = smtp_tester.build_custom_email(
                config=config,
                recipients=recipients,
                subject=subject,
                body=body,
                is_html=is_html,
            )

        client, warning = smtp_tester.connect_and_secure(
            config,
            on_step=tracker.on_step,
            on_status=tracker.on_status,
        )
        smtp_tester.authenticate_smtp(
            client,
            config,
            on_step=tracker.on_step,
            on_status=tracker.on_status,
        )
        smtp_tester.send_welcome_email(
            client=client,
            config=config,
            message=message,
            recipients=recipients,
            on_step=tracker.on_step,
            on_status=tracker.on_status,
        )
        return HTTPStatus.OK, {
            "ok": True,
            "steps": tracker.steps,
            "warning": warning,
            "summary": {
                "host": config.host,
                "port": config.port,
                "encryption": config.encryption.value,
                "authentication": "SUCCESS",
                "email_submission": "SUCCESS",
                "from": f"{config.from_name} <{config.from_email}>",
                "to": recipients,
                "subject": subject,
                "note": (
                    "The SMTP server accepted the message for outbound delivery. "
                    "Final inbox placement depends on recipient mail policies, "
                    "DNS (SPF/DKIM/DMARC), and spam filters."
                ),
            },
        }
    except smtp_tester.SMTPTesterError as err:
        tracker.mark_failed(err.step)
        return HTTPStatus.BAD_REQUEST, {
            "ok": False,
            "steps": tracker.steps,
            "error": serialize_error(err),
        }
    finally:
        smtp_tester.close_smtp_client(client)


def get_public_env_status(
    is_public_bind: bool = False,
    access_key_enabled: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    """Return non-secret `.env`/environment configuration summary (never includes password)."""
    try:
        env_values = smtp_tester.load_env_file(allow_process_env=True)
        config = smtp_tester.validate_config(env_values)
    except smtp_tester.SMTPTesterError as err:
        return HTTPStatus.OK, {
            "ok": False,
            "error": serialize_error(err),
        }

    has_placeholders = (
        config.username in PLACEHOLDER_VALUES
        or config.password in PLACEHOLDER_VALUES
        or config.from_email in PLACEHOLDER_VALUES
    )
    public_warning = None
    if is_public_bind and not access_key_enabled:
        public_warning = (
            "Security notice: This UI is bound publicly without UI_ACCESS_KEY. "
            "Set UI_ACCESS_KEY in your environment variables so unauthorized visitors "
            "cannot send emails using your server SMTP credentials."
        )
    return HTTPStatus.OK, {
        "ok": True,
        "public_warning": public_warning,
        "config": {
            "host": config.host,
            "port": config.port,
            "encryption": config.encryption.value,
            "username": config.username,
            "from_email": config.from_email,
            "from_name": config.from_name,
            "test_recipient": config.test_recipient,
            "timeout": config.timeout,
            "password_configured": bool(config.password),
            "has_placeholder_values": has_placeholders,
        },
    }


def make_handler(
    csrf_token: str,
    bind_host: str = DEFAULT_HOST,
    access_key: str = "",
) -> type[BaseHTTPRequestHandler]:
    """Create a request handler bound to a per-server CSRF token and optional access key."""
    is_public_bind = bind_host not in {"127.0.0.1", "localhost", "::1"}
    allowed_hosts = {"127.0.0.1", "localhost"}
    render_host = (os.environ.get("RENDER_EXTERNAL_HOSTNAME") or "").strip().lower()
    if render_host:
        allowed_hosts.add(render_host)
    extra_hosts = (os.environ.get("ALLOWED_HOSTS") or "").strip().lower()
    if extra_hosts:
        for h in extra_hosts.split(","):
            if h.strip():
                allowed_hosts.add(h.strip())
    has_explicit_public_allowlist = bool(render_host or extra_hosts)

    class SMTPWebHandler(BaseHTTPRequestHandler):
        server_version = "SMTPMailerUI/1.0"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            # Keep server stdout concise and never log request payloads or secrets.
            return

        def _is_allowed_host(self) -> bool:
            host_header = (self.headers.get("Host") or "").strip().lower()
            if not host_header:
                return False
            parsed = urlparse(f"//{host_header}")
            hostname = parsed.hostname or ""
            if not is_public_bind:
                return hostname in {"127.0.0.1", "localhost"}
            if has_explicit_public_allowlist:
                return hostname in allowed_hosts
            return bool(VALID_HOST_RE.match(hostname))

        def _check_access_key(self) -> bool:
            if not access_key:
                return True
            provided = self.headers.get("X-Access-Key") or ""
            return secrets.compare_digest(provided, access_key)

        def _send_common_headers(self, content_type: str, length: int) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")

        def _send_json(self, status: int, data: Dict[str, Any]) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self._send_common_headers("application/json; charset=utf-8", len(body))
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html_text: str) -> None:
            body = html_text.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self._send_common_headers("text/html; charset=utf-8", len(body))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            content_type = (self.headers.get("Content-Type") or "").lower()
            if "application/json" not in content_type:
                return None, "Content-Type must be application/json."

            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len or "0")
            except ValueError:
                return None, "Invalid Content-Length header."

            if length <= 0 or length > MAX_REQUEST_BYTES:
                return None, "Request body size is invalid or exceeds limit."

            raw_bytes = self.rfile.read(length)
            try:
                parsed = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None, "Malformed JSON payload."

            if not isinstance(parsed, dict):
                return None, "JSON payload must be an object."
            return parsed, None

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/healthz":
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if not self._is_allowed_host():
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": {"error_type": "Forbidden Host", "details": "Invalid Host header."}},
                )
                return

            if path == "/":
                html_source = TEMPLATE_PATH.read_text(encoding="utf-8")
                rendered = (
                    html_source
                    .replace("{{CSRF_TOKEN_JSON}}", json.dumps(csrf_token))
                    .replace("{{ACCESS_KEY_REQUIRED_JSON}}", json.dumps(bool(access_key)))
                    .replace("{{IS_HOSTED_JSON}}", json.dumps(is_public_bind))
                )
                self._send_html(rendered)
                return

            if path == "/api/config":
                if not self._check_access_key():
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {
                            "ok": False,
                            "access_key_required": True,
                            "error": {
                                "step": "Access Control",
                                "error_type": "UI Access Key Required",
                                "details": "Enter UI_ACCESS_KEY to unlock the SMTP Browser UI.",
                                "troubleshooting": [],
                            },
                        },
                    )
                    return
                status, data = get_public_env_status(
                    is_public_bind=is_public_bind,
                    access_key_enabled=bool(access_key),
                )
                self._send_json(status, data)
                return

            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "error": {"error_type": "Not Found", "details": "Unknown endpoint."}},
            )

        def do_POST(self) -> None:  # noqa: N802
            if not self._is_allowed_host():
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": {"error_type": "Forbidden Host", "details": "Invalid Host header."}},
                )
                return

            if not self._check_access_key():
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {
                        "ok": False,
                        "access_key_required": True,
                        "error": {
                            "step": "Access Control",
                            "error_type": "Invalid UI Access Key",
                            "details": "Provide a valid UI_ACCESS_KEY to perform this action.",
                            "troubleshooting": ["Check the UI_ACCESS_KEY configured in your server environment."],
                        },
                    },
                )
                return

            provided_token = self.headers.get("X-CSRF-Token") or ""
            if not secrets.compare_digest(provided_token, csrf_token):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "ok": False,
                        "error": {
                            "step": "Request Security",
                            "error_type": "Invalid CSRF token",
                            "details": "Refresh the page and try again.",
                            "troubleshooting": ["Reload the browser tab at http://127.0.0.1."],
                        },
                    },
                )
                return

            payload, parse_err = self._read_json_body()
            if parse_err is not None or payload is None:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": {
                            "step": "Request Validation",
                            "error_type": "Invalid Request",
                            "details": parse_err or "Invalid payload.",
                            "troubleshooting": [],
                        },
                    },
                )
                return

            path = urlparse(self.path).path
            if path == "/api/test-connection":
                status, data = execute_connection_test(payload)
                self._send_json(status, data)
                return

            if path == "/api/send":
                status, data = execute_send_email(payload)
                self._send_json(status, data)
                return

            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "error": {"error_type": "Not Found", "details": "Unknown endpoint."}},
            )

    return SMTPWebHandler


def create_server(
    port: Optional[int] = None,
    host: Optional[str] = None,
    access_key: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, int, str]:
    """Bind the HTTP server on `host:port` (defaults to 127.0.0.1:8000 locally or 0.0.0.0:$PORT in cloud)."""
    if not TEMPLATE_PATH.is_file():
        raise FileNotFoundError(f"UI template not found at '{TEMPLATE_PATH}'.")

    is_cloud_env = bool(os.environ.get("PORT") or os.environ.get("RENDER"))
    resolved_host = host or os.environ.get("HOST") or ("0.0.0.0" if is_cloud_env else DEFAULT_HOST)
    resolved_port = port if port is not None else int(os.environ.get("PORT", DEFAULT_PORT))
    resolved_access_key = (
        access_key if access_key is not None else os.environ.get("UI_ACCESS_KEY", "")
    )

    csrf_token = secrets.token_urlsafe(32)
    handler_cls = make_handler(
        csrf_token=csrf_token,
        bind_host=resolved_host,
        access_key=resolved_access_key,
    )

    try:
        server = ThreadingHTTPServer((resolved_host, resolved_port), handler_cls)
    except OSError:
        if resolved_port != DEFAULT_PORT or is_cloud_env:
            raise
        server = ThreadingHTTPServer((resolved_host, 0), handler_cls)

    actual_port = server.server_address[1]
    return server, actual_port, csrf_token


def main(argv: Optional[List[str]] = None) -> int:
    """Launch the SMTP Browser UI server."""
    is_cloud_env = bool(os.environ.get("PORT") or os.environ.get("RENDER"))
    default_host = "0.0.0.0" if is_cloud_env else DEFAULT_HOST
    default_port = int(os.environ.get("PORT", DEFAULT_PORT))

    parser = argparse.ArgumentParser(
        description="Launch the browser UI for sending emails via your SMTP server."
    )
    parser.add_argument(
        "--host",
        type=str,
        default=default_host,
        help=f"Interface to bind (default: {default_host})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=default_port,
        help=f"TCP port to bind (default: {default_port})",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the default web browser on startup.",
    )
    args = parser.parse_args(argv)

    server, actual_port, _ = create_server(port=args.port, host=args.host)
    display_host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    url = f"http://{display_host}:{actual_port}/"

    print("=" * 48)
    print("       SMTP BROWSER UI SERVER RUNNING")
    print("=" * 48)
    print(f"Listening on    : {args.host}:{actual_port}")
    if not is_cloud_env:
        print(f"Open in browser : {url}")
    print("Press Ctrl+C to stop the server.")
    print("=" * 48)

    if not args.no_browser and not is_cloud_env and args.host in {"127.0.0.1", "localhost"}:
        webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SMTP Browser UI server...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

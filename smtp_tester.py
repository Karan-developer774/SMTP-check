"""Production-ready SMTP Configuration Testing Utility.

Loads SMTP configuration exclusively from a `.env` file, validates settings,
tests server connectivity, TLS/SSL negotiation, EHLO/HELO handshake, SMTP
authentication, and submits a multipart (HTML + plain-text) welcome test email
to the configured `TEST_RECIPIENT`.
"""

from __future__ import annotations

import base64
import errno
import html
import ipaddress
import math
import os
import re
import smtplib
import socket
import ssl
import sys
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from enum import Enum
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from dotenv import dotenv_values, load_dotenv

DEFAULT_TIMEOUT_SECONDS = 15.0
DIVIDER = "=" * 40

STEP_LOAD_ENV = "[1/6] Loading environment variables"
STEP_VALIDATE_CONFIG = "[2/6] Validating SMTP configuration"
STEP_CONNECT = "[3/6] Connecting to SMTP server"
STEP_SECURE = "[4/6] Establishing secure connection"
STEP_AUTH = "[5/6] Authenticating SMTP credentials"
STEP_SEND = "[6/6] Sending welcome test email"

REQUIRED_ENV_VARS: Tuple[str, ...] = (
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USERNAME",
    "SMTP_PASSWORD",
    "SMTP_ENCRYPTION",
    "SMTP_FROM_EMAIL",
    "SMTP_FROM_NAME",
    "TEST_RECIPIENT",
)

EMAIL_REGEX = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$"
)
HOSTNAME_LABEL_REGEX = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$")

QUOTA_KEYWORDS: Tuple[str, ...] = (
    "quota",
    "daily limit",
    "sending limit",
    "rate limit",
    "too many messages",
    "limit exceeded",
    "exceeded your",
    "maximum sending rate",
    "daily user sending",
    "message threshold",
    "throttl",
    "5.4.5",
)

RELAY_KEYWORDS: Tuple[str, ...] = (
    "relay",
    "relaying denied",
    "relay access denied",
    "unable to relay",
    "not permitted to relay",
    "we do not relay",
    "relaying not allowed",
)

SENDER_KEYWORDS: Tuple[str, ...] = (
    "sender",
    "from address",
    "mail from",
    "sendasdenied",
    "not owned",
    "owned by user",
    "unverified sender",
    "5.1.7",
    "5.1.8",
)

RECIPIENT_KEYWORDS: Tuple[str, ...] = (
    "recipient",
    "rcpt",
    "user unknown",
    "no such user",
    "unknown user",
    "mailbox unavailable",
    "mailbox not found",
    "does not exist",
    "bad destination",
    "5.1.1",
    "5.1.2",
    "5.1.3",
)

CERT_ERROR_KEYWORDS: Tuple[str, ...] = (
    "certificate_verify_failed",
    "certificate verify failed",
    "hostname mismatch",
    "self signed certificate",
    "self-signed certificate",
    "unable to get local issuer certificate",
    "certificate has expired",
    "not yet valid",
    "ip address mismatch",
)

TIMEOUT_ERRNOS = {
    code
    for code in (
        getattr(errno, "ETIMEDOUT", None),
        getattr(errno, "WSAETIMEDOUT", None),
        10060,
    )
    if code is not None
}

REFUSED_ERRNOS = {
    code
    for code in (
        getattr(errno, "ECONNREFUSED", None),
        getattr(errno, "WSAECONNREFUSED", None),
        10061,
    )
    if code is not None
}

UNAVAILABLE_ERRNOS = {
    code
    for code in (
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "ECONNABORTED", None),
        getattr(errno, "WSAEHOSTUNREACH", None),
        getattr(errno, "WSAENETUNREACH", None),
        getattr(errno, "WSAECONNRESET", None),
        getattr(errno, "WSAECONNABORTED", None),
        10051,
        10053,
        10054,
        10065,
    )
    if code is not None
}


class EncryptionMode(str, Enum):
    """Supported SMTP transport encryption modes."""

    STARTTLS = "STARTTLS"
    SSL = "SSL/TLS"
    NONE = "NONE"


ENCRYPTION_ALIASES: Dict[str, EncryptionMode] = {
    "tls": EncryptionMode.STARTTLS,
    "starttls": EncryptionMode.STARTTLS,
    "ssl": EncryptionMode.SSL,
    "smtps": EncryptionMode.SSL,
    "none": EncryptionMode.NONE,
    "unencrypted": EncryptionMode.NONE,
    "plain": EncryptionMode.NONE,
}


@dataclass(frozen=True)
class SMTPConfig:
    """Validated SMTP configuration loaded from `.env`."""

    host: str
    port: int
    username: str = field(repr=False)
    password: str = field(repr=False)
    encryption: EncryptionMode
    from_email: str
    from_name: str
    test_recipient: str
    timeout: float = DEFAULT_TIMEOUT_SECONDS


class SMTPTesterError(Exception):
    """Structured error carrying step context and troubleshooting guidance."""

    def __init__(
        self,
        step: str,
        error_type: str,
        details: str,
        troubleshooting: Sequence[str],
    ) -> None:
        super().__init__(details)
        self.step = step
        self.error_type = error_type
        self.details = details
        self.troubleshooting = list(troubleshooting)


def print_banner(title: str) -> None:
    """Print a centered section banner."""
    print(DIVIDER)
    print(title.center(len(DIVIDER)))
    print(DIVIDER)


def print_step(step_label: str) -> None:
    """Print a step progress header."""
    print(f"\n{step_label}...")


def print_step_status(status: str) -> None:
    """Print an indented step outcome."""
    print(f"      {status}")


def decode_smtp_response(resp: object) -> str:
    """Decode an SMTP server response payload safely into a clean string."""
    if resp is None:
        return ""
    if isinstance(resp, bytes):
        text = resp.decode("utf-8", errors="replace")
    else:
        text = str(resp)
    return " ".join(text.split())


def redact_secrets(text: str, config: Optional[SMTPConfig]) -> str:
    """Redact passwords and encoded auth tokens from diagnostic output."""
    if not text or config is None:
        return text

    redacted = text
    candidates: List[str] = []

    if config.password:
        if len(config.password) >= 4:
            candidates.append(config.password)
        pw_b64 = base64.b64encode(config.password.encode("utf-8")).decode("ascii")
        if len(pw_b64) >= 4:
            candidates.append(pw_b64)
        plain_blob = f"\0{config.username}\0{config.password}".encode("utf-8")
        candidates.append(base64.b64encode(plain_blob).decode("ascii"))

    for secret in candidates:
        if secret and secret in redacted:
            redacted = redacted.replace(secret, "***REDACTED***")
    return redacted


def resolve_env_path() -> Path:
    """Locate `.env` in cwd, script dir, or Render Secret Files (`/etc/secrets/.env`)."""
    candidates = (
        Path.cwd() / ".env",
        Path(__file__).resolve().parent / ".env",
        Path("/etc/secrets/.env"),
    )
    for path in candidates:
        if path.is_file():
            return path
    return candidates[0]


def load_env_file(allow_process_env: bool = False) -> Dict[str, str]:
    """Load and verify all required SMTP variables from `.env` (or process env in cloud mode)."""
    env_path = resolve_env_path()

    if env_path.is_file():
        try:
            load_dotenv(dotenv_path=env_path, override=True)
            raw_values: Dict[str, Optional[str]] = dict(dotenv_values(env_path))
        except OSError as exc:
            raise SMTPTesterError(
                step=STEP_LOAD_ENV,
                error_type="Unreadable .env file",
                details=f"Could not read '{env_path}': {exc}",
                troubleshooting=[
                    "Verify file permissions on '.env'.",
                    "Ensure '.env' is UTF-8 encoded plain text with KEY=VALUE lines.",
                ],
            ) from exc
        source_label = "'.env'"
    elif allow_process_env:
        raw_values = {
            key: os.environ.get(key)
            for key in (*REQUIRED_ENV_VARS, "SMTP_TIMEOUT")
        }
        source_label = "server environment variables"
    else:
        raise SMTPTesterError(
            step=STEP_LOAD_ENV,
            error_type="Missing .env file",
            details=f"Configuration file not found at '{env_path}'.",
            troubleshooting=[
                "Copy '.env.example' to '.env' in the project root directory.",
                "Populate all required SMTP variables inside '.env'.",
                "Run 'python smtp_tester.py' from the project directory.",
            ],
        )

    missing: List[str] = []
    loaded: Dict[str, str] = {}

    for key in REQUIRED_ENV_VARS:
        val = raw_values.get(key)
        if val is None or val.strip() == "":
            missing.append(key)
        else:
            loaded[key] = val

    optional_timeout = raw_values.get("SMTP_TIMEOUT")
    if optional_timeout is not None and optional_timeout.strip() != "":
        loaded["SMTP_TIMEOUT"] = optional_timeout

    if missing:
        raise SMTPTesterError(
            step=STEP_LOAD_ENV,
            error_type="Missing required environment variables",
            details=f"Required variables missing or empty in {source_label}: {', '.join(missing)}.",
            troubleshooting=[
                f"Define non-empty values for {', '.join(missing)} in {source_label}.",
                "Compare your configuration against '.env.example'.",
                "Or, in the Browser UI, use 'Optional: Test with temporary SMTP credentials'.",
            ],
        )

    return loaded


def validate_smtp_host(raw_host: str) -> str:
    """Validate and normalize `SMTP_HOST` (hostname, IPv4, or IPv6 literal)."""
    host = raw_host.strip()

    if not host or any(ch.isspace() for ch in host):
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP host",
            details="SMTP_HOST is empty or contains whitespace.",
            troubleshooting=[
                "Set SMTP_HOST to a valid hostname or IP address (e.g., smtp.gmail.com).",
                "Remove any leading, trailing, or embedded spaces.",
            ],
        )

    if "://" in host or "/" in host:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP host",
            details=f"SMTP_HOST '{host}' must not include a URL scheme or path.",
            troubleshooting=[
                "Use only the hostname (e.g., 'smtp.gmail.com'), not 'smtp://smtp.gmail.com'.",
            ],
        )

    if host.startswith("[") and host.endswith("]"):
        inner_ip = host[1:-1]
        try:
            ipaddress.ip_address(inner_ip)
            return inner_ip
        except ValueError as exc:
            raise SMTPTesterError(
                step=STEP_VALIDATE_CONFIG,
                error_type="Invalid SMTP host",
                details=f"SMTP_HOST '{host}' is not a valid IPv6 address.",
                troubleshooting=[
                    "Check IPv6 syntax or use the SMTP server's hostname instead.",
                ],
            ) from exc

    if ":" in host:
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError as exc:
            raise SMTPTesterError(
                step=STEP_VALIDATE_CONFIG,
                error_type="Invalid SMTP host",
                details=(
                    f"SMTP_HOST '{host}' contains a colon. Do not embed ':port' in SMTP_HOST."
                ),
                troubleshooting=[
                    "Put only the hostname in SMTP_HOST (e.g., 'smtp.gmail.com').",
                    "Set the port number separately in SMTP_PORT (e.g., '587').",
                ],
            ) from exc

    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    candidate = host[:-1] if host.endswith(".") else host
    try:
        ascii_host = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP host",
            details=f"SMTP_HOST '{host}' is not a valid domain name.",
            troubleshooting=[
                "Verify the spelling of SMTP_HOST in '.env'.",
            ],
        ) from exc

    if not ascii_host or len(ascii_host) > 253:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP host",
            details=f"SMTP_HOST '{host}' has an invalid length.",
            troubleshooting=[
                "Verify the hostname in SMTP_HOST does not exceed 253 characters.",
            ],
        )

    labels = ascii_host.split(".")
    if any(not HOSTNAME_LABEL_REGEX.match(label) for label in labels):
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP host",
            details=f"SMTP_HOST '{host}' contains invalid hostname characters.",
            troubleshooting=[
                "Use a valid DNS hostname (letters, digits, hyphens, dots) or IP address.",
                "Examples: smtp.gmail.com, smtp.office365.com, smtp.mail.yahoo.com.",
            ],
        )

    return host


def validate_smtp_port(raw_port: str) -> int:
    """Validate `SMTP_PORT` is an integer in the range 1..65535."""
    cleaned = raw_port.strip()

    if not re.fullmatch(r"\d+", cleaned):
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP port",
            details=f"SMTP_PORT '{cleaned}' is not a valid integer.",
            troubleshooting=[
                "Set SMTP_PORT to a numeric TCP port between 1 and 65535.",
                "Common SMTP ports: 587 (STARTTLS), 465 (SSL/TLS), 2525, or 25.",
            ],
        )

    port = int(cleaned)
    if not (1 <= port <= 65535):
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP port",
            details=f"SMTP_PORT '{port}' is out of range (must be 1-65535).",
            troubleshooting=[
                "Set SMTP_PORT to a valid port between 1 and 65535.",
                "Use 587 for STARTTLS or 465 for implicit SSL/TLS.",
            ],
        )

    return port


def validate_email_address(raw_email: str, field_name: str) -> str:
    """Validate a single email address and prevent CRLF header injection."""
    if "\r" in raw_email or "\n" in raw_email:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type=f"Invalid {field_name}",
            details=f"{field_name} contains disallowed newline characters.",
            troubleshooting=[
                f"Ensure {field_name} is a single plain email address (user@domain.com).",
            ],
        )

    email_addr = raw_email.strip()
    if not EMAIL_REGEX.match(email_addr) or ".." in email_addr.split("@", 1)[1]:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type=f"Invalid {field_name}",
            details=f"{field_name} '{email_addr}' is not a valid email address.",
            troubleshooting=[
                f"Set {field_name} to a valid single email address (e.g., user@example.com).",
                "Do not include display names or multiple comma-separated addresses here.",
            ],
        )

    return email_addr


def validate_config(env_values: Dict[str, str]) -> SMTPConfig:
    """Validate all loaded configuration values and build `SMTPConfig`."""
    host = validate_smtp_host(env_values["SMTP_HOST"])
    port = validate_smtp_port(env_values["SMTP_PORT"])

    raw_encryption = env_values["SMTP_ENCRYPTION"].strip().lower()
    encryption = ENCRYPTION_ALIASES.get(raw_encryption)
    if encryption is None:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP encryption setting",
            details=(
                f"Unsupported SMTP_ENCRYPTION '{raw_encryption}'. "
                "Allowed values: tls, starttls, ssl, smtps, none."
            ),
            troubleshooting=[
                "Set SMTP_ENCRYPTION=tls (or starttls) for port 587.",
                "Set SMTP_ENCRYPTION=ssl (or smtps) for port 465.",
                "Set SMTP_ENCRYPTION=none only if you explicitly want unencrypted SMTP.",
            ],
        )

    username = env_values["SMTP_USERNAME"].strip()
    password = env_values["SMTP_PASSWORD"]  # Preserve exact password characters

    from_email = validate_email_address(env_values["SMTP_FROM_EMAIL"], "SMTP_FROM_EMAIL")
    test_recipient = validate_email_address(env_values["TEST_RECIPIENT"], "TEST_RECIPIENT")

    raw_from_name = env_values["SMTP_FROM_NAME"]
    if "\r" in raw_from_name or "\n" in raw_from_name:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP_FROM_NAME",
            details="SMTP_FROM_NAME contains disallowed newline characters.",
            troubleshooting=["Set SMTP_FROM_NAME to a single-line display name."],
        )
    from_name = raw_from_name.strip()
    if not from_name:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid SMTP_FROM_NAME",
            details="SMTP_FROM_NAME must not be empty.",
            troubleshooting=["Provide a sender display name in SMTP_FROM_NAME."],
        )

    timeout = DEFAULT_TIMEOUT_SECONDS
    if "SMTP_TIMEOUT" in env_values:
        try:
            timeout = float(env_values["SMTP_TIMEOUT"].strip())
            if not math.isfinite(timeout) or timeout <= 0:
                raise ValueError("non-positive timeout")
        except ValueError as exc:
            raise SMTPTesterError(
                step=STEP_VALIDATE_CONFIG,
                error_type="Invalid SMTP_TIMEOUT",
                details=f"SMTP_TIMEOUT '{env_values['SMTP_TIMEOUT']}' must be a positive number.",
                troubleshooting=[
                    "Set SMTP_TIMEOUT to a positive number of seconds (e.g., 15) or remove it.",
                ],
            ) from exc

    return SMTPConfig(
        host=host,
        port=port,
        username=username,
        password=password,
        encryption=encryption,
        from_email=from_email,
        from_name=from_name,
        test_recipient=test_recipient,
        timeout=timeout,
    )


def create_secure_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS context with certificate and hostname verification enabled."""
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def get_safe_local_hostname() -> Optional[str]:
    """Return a safe ASCII local hostname for EHLO/HELO if the OS FQDN is non-ASCII."""
    try:
        fqdn = socket.getfqdn()
    except OSError:
        return "localhost"
    if not fqdn or not fqdn.isascii():
        return "localhost"
    return None


def perform_ehlo_or_helo(client: smtplib.SMTP) -> None:
    """Perform EHLO handshake, falling back to HELO if ESMTP is unsupported."""
    code, msg = client.ehlo()
    if 200 <= code <= 299:
        return
    helo_code, helo_msg = client.helo()
    if 200 <= helo_code <= 299:
        return
    raise smtplib.SMTPHeloError(helo_code, helo_msg or msg)


def port_encryption_mismatch_hint(config: SMTPConfig) -> Optional[str]:
    """Return a helpful hint when port and encryption mode commonly mismatch."""
    if config.port == 465 and config.encryption == EncryptionMode.STARTTLS:
        return (
            "Port 465 typically expects implicit SSL/TLS (SMTP_ENCRYPTION=ssl), "
            "not STARTTLS (tls)."
        )
    if config.port == 587 and config.encryption == EncryptionMode.SSL:
        return (
            "Port 587 typically expects STARTTLS (SMTP_ENCRYPTION=tls), "
            "not implicit SSL/TLS (ssl)."
        )
    return None


def is_ssl_cert_error(exc: ssl.SSLError) -> bool:
    """Return True when an SSLError is a certificate validation failure."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    lowered = str(exc).lower()
    return any(keyword in lowered for keyword in CERT_ERROR_KEYWORDS)


def _build_text_error_spec(
    error_type: str,
    config: SMTPConfig,
) -> Tuple[str, List[str]]:
    """Return default detail message and troubleshooting tips for an error category."""
    specs: Dict[str, Tuple[str, List[str]]] = {
        "Sending quota exceeded": (
            "The account or server sending limit has been reached.",
            [
                "Your SMTP account has exceeded its hourly, daily, or per-minute sending quota.",
                "Wait for the provider's quota window to reset before retrying.",
                "Check your provider dashboard (e.g., Gmail daily limit, SES sending quota, cPanel/Hostinger hourly limit).",
                "Avoid sending repeated test bursts in quick succession.",
            ],
        ),
        "SMTP relay denied": (
            "The server refused to relay to the recipient domain.",
            [
                "Verify SMTP authentication is active and SMTP_USERNAME is authorized to send to external domains.",
                "Confirm SMTP_FROM_EMAIL uses a domain hosted or authorized on this SMTP server.",
                "Check whether the server restricts relaying by client IP allowlist or requires port 587/465 instead of port 25.",
            ],
        ),
        "SMTP server unavailable": (
            "Service unavailable; server closed the channel.",
            [
                "The SMTP server is temporarily busy, under maintenance, or rate-limiting connections from your IP.",
                "Wait a few minutes and retry the test.",
                "Check your SMTP provider's service status and connection concurrency limits.",
            ],
        ),
        "Sender address rejected": (
            f"Server rejected sender address {config.from_email}.",
            [
                f"Ensure SMTP_FROM_EMAIL ('{config.from_email}') matches SMTP_USERNAME or an authorized alias on the account.",
                "Many providers (Gmail, Outlook/Office 365, Zoho, Hostinger, cPanel) block sending from unowned From addresses.",
                "For Amazon SES: verify the sender email address or domain in SES Verified Identities.",
            ],
        ),
        "Recipient address rejected": (
            f"Server rejected recipient address {config.test_recipient}.",
            [
                f"Verify TEST_RECIPIENT ('{config.test_recipient}') is spelled correctly and exists.",
                "For Amazon SES in Sandbox mode: verify both sender and TEST_RECIPIENT in SES Identities before sending.",
                "Confirm the recipient domain has valid MX records and is accepting mail.",
            ],
        ),
    }
    return specs.get(
        error_type,
        (
            "Unexpected SMTP protocol error.",
            [
                "Review the SMTP status code and server response above.",
                "Verify sender, recipient, and account permissions with your SMTP provider.",
            ],
        ),
    )


def classify_text_error(
    code: Optional[int],
    response_text: str,
    config: SMTPConfig,
    step: str,
    default_type: str,
) -> SMTPTesterError:
    """Classify an SMTP status code + response message into an actionable error."""
    safe_resp = redact_secrets(response_text, config)
    lowered = safe_resp.lower()
    code_prefix = f"SMTP {code}: " if code is not None else ""

    matched_type = default_type
    if any(kw in lowered for kw in QUOTA_KEYWORDS):
        matched_type = "Sending quota exceeded"
    elif any(kw in lowered for kw in RELAY_KEYWORDS):
        matched_type = "SMTP relay denied"
    elif code == 421:
        matched_type = "SMTP server unavailable"
    elif any(kw in lowered for kw in SENDER_KEYWORDS):
        matched_type = "Sender address rejected"
    elif any(kw in lowered for kw in RECIPIENT_KEYWORDS):
        matched_type = "Recipient address rejected"

    fallback_detail, troubleshooting = _build_text_error_spec(matched_type, config)
    return SMTPTesterError(
        step=step,
        error_type=matched_type,
        details=f"{code_prefix}{safe_resp or fallback_detail}",
        troubleshooting=troubleshooting,
    )


def _prepend_hint(tips: List[str], hint: Optional[str]) -> List[str]:
    """Prepend an optional port/encryption mismatch hint to troubleshooting steps."""
    return [hint, *tips] if hint else tips


def _classify_network_or_tls_error(
    exc: Exception,
    config: SMTPConfig,
    step: str,
    hint: Optional[str],
) -> Optional[SMTPTesterError]:
    """Classify DNS, timeout, connection refusal, SSL cert, and TLS errors."""
    if isinstance(exc, socket.gaierror):
        return SMTPTesterError(
            step=step,
            error_type="Invalid SMTP host",
            details=f"Could not resolve hostname '{config.host}': {exc}",
            troubleshooting=[
                f"Check the spelling of SMTP_HOST ('{config.host}') in '.env'.",
                "Ensure your machine has working internet and DNS connectivity.",
                "Confirm the hostname is correct for your provider/region (e.g., Amazon SES region).",
            ],
        )

    if isinstance(exc, (TimeoutError, socket.timeout)) or (
        isinstance(exc, OSError) and getattr(exc, "errno", None) in TIMEOUT_ERRNOS
    ):
        return SMTPTesterError(
            step=step,
            error_type="Connection timeout",
            details=(
                f"Timed out after {config.timeout:g}s communicating with "
                f"{config.host}:{config.port}."
            ),
            troubleshooting=_prepend_hint(
                [
                    f"Verify '{config.host}:{config.port}' is reachable and not blocked by a firewall, VPN, or ISP.",
                    "Many ISPs and cloud VMs block outbound port 25; prefer port 587 (tls) or 465 (ssl).",
                    "Increase SMTP_TIMEOUT in '.env' (default is 15 seconds) if the network is slow.",
                ],
                hint,
            ),
        )

    if isinstance(exc, ConnectionRefusedError) or (
        isinstance(exc, OSError) and getattr(exc, "errno", None) in REFUSED_ERRNOS
    ):
        return SMTPTesterError(
            step=step,
            error_type="Connection refused",
            details=f"Connection actively refused by {config.host}:{config.port}.",
            troubleshooting=_prepend_hint(
                [
                    f"Verify an SMTP service is listening on {config.host}:{config.port}.",
                    "Confirm SMTP_PORT matches your provider's documented port (usually 587 or 465).",
                    "Check local firewalls, security groups, or server IP allowlists.",
                ],
                hint,
            ),
        )

    if isinstance(exc, ssl.SSLError):
        safe_msg = redact_secrets(str(exc), config)
        if is_ssl_cert_error(exc):
            return SMTPTesterError(
                step=step,
                error_type="SSL certificate verification failure",
                details=f"TLS certificate validation failed for '{config.host}': {safe_msg}",
                troubleshooting=[
                    f"Ensure SMTP_HOST ('{config.host}') matches the domain on the server's SSL certificate.",
                    "If using a custom domain like 'mail.yourdomain.com' on shared hosting, try the provider's official SMTP hostname instead.",
                    "Verify your OS system date/time and root CA certificates are up to date.",
                    "For private/internal CAs, install the root CA into your system trust store (never disable verification).",
                ],
            )
        return SMTPTesterError(
            step=step,
            error_type="TLS handshake failure",
            details=f"TLS/SSL negotiation failed with {config.host}:{config.port}: {safe_msg}",
            troubleshooting=_prepend_hint(
                [
                    f"Verify SMTP_ENCRYPTION ('{config.encryption.value}') matches SMTP_PORT ({config.port}).",
                    "A 'WRONG_VERSION_NUMBER' error typically means 'ssl' was set on a STARTTLS port (587) or 'tls' on an SSL port (465).",
                    "Ensure the server supports TLS 1.2 or TLS 1.3.",
                ],
                hint,
            ),
        )

    if isinstance(exc, (smtplib.SMTPServerDisconnected, ConnectionResetError, BrokenPipeError)) or (
        isinstance(exc, OSError) and getattr(exc, "errno", None) in UNAVAILABLE_ERRNOS
    ):
        safe_msg = redact_secrets(str(exc), config)
        return SMTPTesterError(
            step=step,
            error_type="SMTP server unavailable",
            details=f"Connection lost or server unavailable ({safe_msg}).",
            troubleshooting=_prepend_hint(
                [
                    "The SMTP server closed the connection unexpectedly or is temporarily unavailable.",
                    "Check your provider's status page and rate/connection limits.",
                    "Verify your public IP is not blocked or throttled by the server.",
                ],
                hint,
            ),
        )

    return None


def _classify_smtp_protocol_error(
    exc: Exception,
    config: SMTPConfig,
    step: str,
    hint: Optional[str],
) -> Optional[SMTPTesterError]:
    """Classify SMTP protocol, authentication, capability, and address errors."""
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        resp_text = redact_secrets(decode_smtp_response(exc.smtp_error), config)
        code = exc.smtp_code
        error_type = (
            "Authentication rejected (535) - Incorrect SMTP username/password"
            if code == 535
            else f"Incorrect SMTP username/password (SMTP {code})"
        )
        return SMTPTesterError(
            step=step,
            error_type=error_type,
            details=f"SMTP {code}: {resp_text or 'Server rejected SMTP credentials.'}",
            troubleshooting=[
                "Verify SMTP_USERNAME and SMTP_PASSWORD in '.env' (no typos or unintended spaces).",
                "Most providers require your full email address as SMTP_USERNAME.",
                "Gmail / Yahoo / Zoho / Outlook (2FA enabled): generate and use an App Password (enter Gmail App Passwords without spaces).",
                "Microsoft 365 / Office 365: confirm 'Authenticated SMTP' is enabled for the mailbox in Exchange Admin Center.",
                "Amazon SES: use SMTP credentials generated in the SES console, not your IAM/AWS console password.",
            ],
        )

    if isinstance(exc, smtplib.SMTPNotSupportedError):
        safe_msg = redact_secrets(str(exc), config)
        if step == STEP_SECURE:
            return SMTPTesterError(
                step=step,
                error_type="TLS handshake failure",
                details=f"STARTTLS not supported by server: {safe_msg}",
                troubleshooting=_prepend_hint(
                    [
                        f"The server at {config.host}:{config.port} did not advertise STARTTLS.",
                        "Try SMTP_ENCRYPTION=ssl with port 465 if the server uses implicit SSL/TLS.",
                        "Only set SMTP_ENCRYPTION=none if the server intentionally operates without encryption.",
                    ],
                    hint,
                ),
            )
        return SMTPTesterError(
            step=step,
            error_type="SMTP authentication not supported",
            details=f"Server does not advertise SMTP AUTH: {safe_msg}",
            troubleshooting=[
                "Ensure TLS/STARTTLS is active before authentication (many servers hide AUTH over plaintext).",
                "Verify you are connecting to a submission port (587 or 465) rather than an inbound MX port (25).",
            ],
        )

    if isinstance(exc, smtplib.SMTPHeloError):
        resp_text = redact_secrets(decode_smtp_response(exc.smtp_error), config)
        if step == STEP_SECURE:
            return SMTPTesterError(
                step=step,
                error_type="TLS handshake failure",
                details=f"Post-STARTTLS EHLO handshake failed (SMTP {exc.smtp_code}): {resp_text}",
                troubleshooting=[
                    "The TLS tunnel opened, but the server rejected the encrypted EHLO/HELO command.",
                    "Check firewall/TLS inspection proxies or server ESMTP configuration.",
                ],
            )
        return SMTPTesterError(
            step=step,
            error_type="SMTP server unavailable",
            details=f"EHLO/HELO rejected (SMTP {exc.smtp_code}): {resp_text}",
            troubleshooting=[
                "The server rejected the initial EHLO/HELO greeting.",
                "Verify the server is a valid SMTP submission endpoint and not blocking your IP/hostname.",
            ],
        )

    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        rcpt_code, rcpt_resp = next(iter(exc.recipients.values()), (None, b""))
        return classify_text_error(
            rcpt_code,
            decode_smtp_response(rcpt_resp),
            config,
            step,
            default_type="Recipient address rejected",
        )

    response_defaults = (
        (smtplib.SMTPConnectError, "SMTP server unavailable"),
        (smtplib.SMTPSenderRefused, "Sender address rejected"),
        (smtplib.SMTPDataError, "Email submission rejected"),
        (smtplib.SMTPResponseException, "SMTP protocol error"),
    )
    for exc_type, default_type in response_defaults:
        if isinstance(exc, exc_type):
            return classify_text_error(
                exc.smtp_code,
                decode_smtp_response(exc.smtp_error),
                config,
                step,
                default_type=default_type,
            )

    return None


def classify_exception(
    exc: Exception,
    config: SMTPConfig,
    step: str,
) -> SMTPTesterError:
    """Map low-level network, SSL/TLS, and SMTP exceptions to structured errors."""
    if isinstance(exc, SMTPTesterError):
        return exc

    hint = port_encryption_mismatch_hint(config)
    classified = _classify_network_or_tls_error(exc, config, step, hint)
    if classified is not None:
        return classified

    classified = _classify_smtp_protocol_error(exc, config, step, hint)
    if classified is not None:
        return classified

    safe_msg = redact_secrets(str(exc), config)
    return SMTPTesterError(
        step=step,
        error_type="SMTP connection error" if isinstance(exc, OSError) else "Unexpected SMTP error",
        details=safe_msg or exc.__class__.__name__,
        troubleshooting=[
            "Verify SMTP_HOST, SMTP_PORT, SMTP_ENCRYPTION, and network connectivity.",
            "Check your SMTP provider's documentation for required connection settings.",
        ],
    )


def connect_and_secure(
    config: SMTPConfig,
    on_step: Callable[[str], None] = print_step,
    on_status: Callable[[str], None] = print_step_status,
) -> Tuple[smtplib.SMTP, Optional[str]]:
    """Execute Steps 3 and 4: connect to SMTP server and negotiate TLS/SSL.

    Returns the connected SMTP client and an optional informational security note.
    """
    ssl_context = create_secure_ssl_context()
    local_hostname = get_safe_local_hostname()
    client: Optional[smtplib.SMTP] = None

    on_step(STEP_CONNECT)
    if config.encryption == EncryptionMode.SSL:
        try:
            client = smtplib.SMTP_SSL(
                host=config.host,
                port=config.port,
                local_hostname=local_hostname,
                timeout=config.timeout,
                context=ssl_context,
            )
        except ssl.SSLError as exc:
            # TCP reached the server before the TLS wrap failed, so Step 3 succeeded.
            on_status("SUCCESS")
            on_step(STEP_SECURE)
            raise classify_exception(exc, config, STEP_SECURE) from exc
        except Exception as exc:
            raise classify_exception(exc, config, STEP_CONNECT) from exc

        on_status("SUCCESS")
        on_step(STEP_SECURE)
        try:
            sock = getattr(client, "sock", None)
            if sock is None or (
                not isinstance(sock, ssl.SSLSocket) and not hasattr(sock, "cipher")
            ):
                raise ssl.SSLError("Implicit SSL/TLS socket was not established.")
            perform_ehlo_or_helo(client)
        except Exception as exc:
            close_smtp_client(client)
            raise classify_exception(exc, config, STEP_SECURE) from exc

        on_status("SUCCESS")
        return client, None

    # Plain TCP connect + EHLO/HELO (for STARTTLS or explicitly unencrypted SMTP)
    try:
        client = smtplib.SMTP(
            host=config.host,
            port=config.port,
            local_hostname=local_hostname,
            timeout=config.timeout,
        )
        perform_ehlo_or_helo(client)
    except Exception as exc:
        close_smtp_client(client)
        raise classify_exception(exc, config, STEP_CONNECT) from exc

    on_status("SUCCESS")
    on_step(STEP_SECURE)

    if config.encryption == EncryptionMode.NONE:
        on_status("SKIPPED (Unencrypted mode explicitly configured)")
        warning = (
            "WARNING: SMTP_ENCRYPTION is explicitly set to unencrypted mode. "
            "Credentials and email content are NOT encrypted in transit."
        )
        return client, warning

    # STARTTLS mode: never fall back to plaintext if STARTTLS is missing
    try:
        if not client.has_extn("starttls"):
            raise smtplib.SMTPNotSupportedError(
                "STARTTLS extension not supported by server."
            )
        client.starttls(context=ssl_context)
        perform_ehlo_or_helo(client)
    except Exception as exc:
        close_smtp_client(client)
        raise classify_exception(exc, config, STEP_SECURE) from exc

    on_status("SUCCESS")
    return client, None


def authenticate_smtp(
    client: smtplib.SMTP,
    config: SMTPConfig,
    on_step: Callable[[str], None] = print_step,
    on_status: Callable[[str], None] = print_step_status,
) -> None:
    """Execute Step 5: authenticate using SMTP credentials."""
    on_step(STEP_AUTH)
    last_auth_error: Optional[smtplib.SMTPAuthenticationError] = None
    client_dict = getattr(client, "__dict__", {})
    had_custom_auth = "auth" in client_dict
    original_auth = getattr(client, "auth", None)
    should_wrap_auth = (
        isinstance(smtplib.SMTP, type)
        and isinstance(client, smtplib.SMTP)
        and callable(original_auth)
    )

    if should_wrap_auth:
        def tracking_auth(*args: object, **kwargs: object) -> Tuple[int, bytes]:
            nonlocal last_auth_error
            try:
                return original_auth(*args, **kwargs)
            except smtplib.SMTPAuthenticationError as auth_exc:
                last_auth_error = auth_exc
                raise

        client.auth = tracking_auth  # type: ignore[method-assign]

    try:
        client.login(config.username, config.password)
    except (smtplib.SMTPServerDisconnected, OSError) as exc:
        if last_auth_error is not None:
            raise classify_exception(last_auth_error, config, STEP_AUTH) from last_auth_error
        raise classify_exception(exc, config, STEP_AUTH) from exc
    except Exception as exc:
        raise classify_exception(exc, config, STEP_AUTH) from exc
    finally:
        if should_wrap_auth:
            if had_custom_auth:
                client.auth = original_auth  # type: ignore[method-assign]
            elif "auth" in client.__dict__:
                del client.auth
    on_status("SUCCESS")


def validate_recipient_list(raw_recipients: str) -> List[str]:
    """Parse and validate a single or comma-separated list of recipient emails."""
    parts = [part.strip() for part in raw_recipients.split(",") if part.strip()]
    if not parts:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid TEST_RECIPIENT",
            details="At least one recipient email address is required.",
            troubleshooting=["Enter one or more valid email addresses separated by commas."],
        )
    deduped: List[str] = []
    seen = set()
    for addr in parts:
        valid = validate_email_address(addr, "Recipient Email")
        key = valid.lower()
        if key not in seen:
            seen.add(key)
            deduped.append(valid)
    return deduped


def _finalize_email_message(
    config: SMTPConfig,
    recipients: Sequence[str],
    subject: str,
    plain_body: str,
    html_body: str,
) -> EmailMessage:
    """Create a standards-compliant multipart/alternative EmailMessage."""
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((config.from_name, config.from_email))
    msg["To"] = ", ".join(recipients)
    msg["Date"] = formatdate(localtime=True)
    domain = config.from_email.rsplit("@", 1)[1]
    msg["Message-ID"] = make_msgid(domain=domain)
    msg.set_content(plain_body, subtype="plain", charset="utf-8")
    msg.add_alternative(html_body, subtype="html", charset="utf-8")
    return msg


def build_welcome_email(
    config: SMTPConfig,
    recipients: Optional[Sequence[str]] = None,
) -> EmailMessage:
    """Construct the multipart plain-text and responsive HTML welcome test email."""
    from_name = config.from_name
    escaped_name = html.escape(from_name)
    escaped_host = html.escape(config.host)
    escaped_port = html.escape(str(config.port))
    escaped_enc = html.escape(config.encryption.value)
    target_recipients = list(recipients) if recipients else [config.test_recipient]

    plain_body = (
        "Hello,\n\n"
        f"Greetings from {from_name}!\n\n"
        "This is a welcome test email sent to verify that the SMTP configuration is working correctly.\n\n"
        "SMTP server connection: Successful\n\n"
        "SMTP authentication: Successful\n\n"
        "Email sending: Successful\n\n"
        "Your SMTP configuration is working properly and can successfully send emails.\n\n"
        "Thank you!\n\n"
        "Best Regards,\n\n"
        f"{from_name}\n\n"
        "This is an automated SMTP verification email.\n"
    )

    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Welcome! SMTP Configuration Test Successful</title>
</head>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1e293b;">
  <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="background-color:#f1f5f9;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:600px;background-color:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e2e8f0;box-shadow:0 4px 14px rgba(15,23,42,0.06);">
          <tr>
            <td style="background:linear-gradient(135deg,#0f172a 0%,#1e3a8a 100%);padding:28px 32px;text-align:left;">
              <p style="margin:0 0 6px 0;font-size:12px;letter-spacing:1.2px;text-transform:uppercase;color:#93c5fd;font-weight:700;">
                SMTP Verification Utility
              </p>
              <h1 style="margin:0;font-size:22px;line-height:1.3;color:#ffffff;font-weight:700;">
                Welcome! SMTP Configuration Test Successful
              </h1>
            </td>
          </tr>
          <tr>
            <td style="padding:32px;">
              <p style="margin:0 0 16px 0;font-size:16px;line-height:1.6;color:#1e293b;">
                Hello,
              </p>
              <p style="margin:0 0 16px 0;font-size:16px;line-height:1.6;color:#1e293b;font-weight:600;">
                Greetings from {escaped_name}!
              </p>
              <p style="margin:0 0 24px 0;font-size:15px;line-height:1.65;color:#475569;">
                This is a welcome test email sent to verify that the SMTP configuration is working correctly.
              </p>
              <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="background-color:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;margin-bottom:24px;">
                <tr>
                  <td style="padding:18px 20px;">
                    <table role="presentation" cellpadding="0" cellspacing="0" width="100%">
                      <tr>
                        <td style="padding:6px 0;font-size:14px;color:#14532d;font-weight:600;">
                          &#10003;&nbsp; SMTP server connection: <span style="color:#15803d;">Successful</span>
                        </td>
                      </tr>
                      <tr>
                        <td style="padding:6px 0;font-size:14px;color:#14532d;font-weight:600;">
                          &#10003;&nbsp; SMTP authentication: <span style="color:#15803d;">Successful</span>
                        </td>
                      </tr>
                      <tr>
                        <td style="padding:6px 0;font-size:14px;color:#14532d;font-weight:600;">
                          &#10003;&nbsp; Email sending: <span style="color:#15803d;">Successful</span>
                        </td>
                      </tr>
                    </table>
                  </td>
                </tr>
              </table>
              <p style="margin:0 0 18px 0;font-size:15px;line-height:1.65;color:#334155;">
                Your SMTP configuration is working properly and can successfully send emails.
              </p>
              <p style="margin:0 0 20px 0;font-size:15px;line-height:1.6;color:#334155;">
                Thank you!
              </p>
              <p style="margin:0 0 24px 0;font-size:15px;line-height:1.6;color:#1e293b;">
                Best Regards,<br>
                <strong>{escaped_name}</strong>
              </p>
              <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="background-color:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;">
                <tr>
                  <td style="padding:12px 16px;font-size:12px;line-height:1.6;color:#64748b;">
                    <strong>Verified Endpoint:</strong> {escaped_host}:{escaped_port} &bull; <strong>Encryption:</strong> {escaped_enc}
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="background-color:#f8fafc;padding:18px 32px;border-top:1px solid #e2e8f0;text-align:center;">
              <p style="margin:0;font-size:12px;line-height:1.5;color:#64748b;">
                This is an automated SMTP verification email.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
"""

    return _finalize_email_message(
        config=config,
        recipients=target_recipients,
        subject="Welcome! SMTP Configuration Test Successful",
        plain_body=plain_body,
        html_body=html_body,
    )


def build_custom_email(
    config: SMTPConfig,
    recipients: Sequence[str],
    subject: str,
    body: str,
    is_html: bool = False,
) -> EmailMessage:
    """Construct a multipart plain-text and HTML email for custom browser submissions."""
    if "\r" in subject or "\n" in subject:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid Email Subject",
            details="Subject contains disallowed newline characters.",
            troubleshooting=["Enter a single-line email subject."],
        )
    clean_subject = subject.strip()
    if not clean_subject:
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid Email Subject",
            details="Email subject must not be empty.",
            troubleshooting=["Enter a subject line before sending."],
        )
    if not body.strip():
        raise SMTPTesterError(
            step=STEP_VALIDATE_CONFIG,
            error_type="Invalid Email Body",
            details="Email message body must not be empty.",
            troubleshooting=["Enter message content before sending."],
        )

    if is_html:
        plain_body = re.sub(r"<[^>]+>", " ", body)
        plain_body = re.sub(r"\s+", " ", plain_body).strip() or body
        html_body = body
    else:
        plain_body = body
        escaped_subject = html.escape(clean_subject)
        escaped_name = html.escape(config.from_name)
        paragraphs = "".join(
            f'<p style="margin:0 0 14px 0;font-size:15px;line-height:1.65;color:#334155;">'
            f'{html.escape(line) if line.strip() else "&nbsp;"}</p>'
            for line in body.splitlines()
        )
        html_body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{escaped_subject}</title>
</head>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1e293b;">
  <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="background-color:#f1f5f9;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:600px;background-color:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e2e8f0;box-shadow:0 4px 14px rgba(15,23,42,0.06);">
          <tr>
            <td style="background:linear-gradient(135deg,#0f172a 0%,#1e3a8a 100%);padding:24px 28px;">
              <h1 style="margin:0;font-size:20px;line-height:1.35;color:#ffffff;font-weight:700;">{escaped_subject}</h1>
            </td>
          </tr>
          <tr>
            <td style="padding:28px;">
              {paragraphs}
              <p style="margin:24px 0 0 0;font-size:14px;line-height:1.6;color:#64748b;">
                Sent by <strong style="color:#1e293b;">{escaped_name}</strong>
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""

    return _finalize_email_message(
        config=config,
        recipients=recipients,
        subject=clean_subject,
        plain_body=plain_body,
        html_body=html_body,
    )


def send_welcome_email(
    client: smtplib.SMTP,
    config: SMTPConfig,
    message: EmailMessage,
    recipients: Optional[Sequence[str]] = None,
    on_step: Callable[[str], None] = print_step,
    on_status: Callable[[str], None] = print_step_status,
) -> None:
    """Execute Step 6: submit the email to configured/target recipient addresses."""
    on_step(STEP_SEND)
    to_addrs = list(recipients) if recipients else [config.test_recipient]
    try:
        refused = client.send_message(
            message,
            from_addr=config.from_email,
            to_addrs=to_addrs,
        )
        if refused:
            raise smtplib.SMTPRecipientsRefused(refused)
    except Exception as exc:
        raise classify_exception(exc, config, STEP_SEND) from exc
    on_status("SUCCESS")


def close_smtp_client(client: Optional[smtplib.SMTP]) -> None:
    """Close the SMTP connection cleanly without masking prior exceptions."""
    if client is None:
        return
    try:
        client.quit()
    except Exception:
        try:
            client.close()
        except Exception:
            pass


def print_failure_report(error: SMTPTesterError) -> None:
    """Display structured failure diagnostics and troubleshooting guidance."""
    print_step_status("FAILED")
    print()
    print_banner("SMTP TEST FAILED")
    print(f"\nFailed Step : {error.step}")
    print(f"Error Type  : {error.error_type}")
    print(f"Details     : {error.details}")
    print("\nTroubleshooting Steps:")
    for idx, step_text in enumerate(error.troubleshooting, start=1):
        print(f"  {idx}. {step_text}")
    print(DIVIDER)


def print_success_report(config: SMTPConfig, warning: Optional[str]) -> None:
    """Display the final test summary distinguishing auth and email submission."""
    print()
    print_banner("SMTP TEST COMPLETED")
    print(f"\nSMTP Host: {config.host}")
    print(f"SMTP Port: {config.port}")
    print(f"Encryption: {config.encryption.value}")
    print("Authentication: SUCCESS")
    print("Email Delivery Submission: SUCCESS")
    print(f"\nFrom: {config.from_name} <{config.from_email}>")
    print(f"To: {config.test_recipient}")
    print("\nYour SMTP configuration is working correctly!")
    print(
        "\nNote: 'Email Delivery Submission: SUCCESS' confirms the SMTP server "
        "accepted the message for outbound delivery. Final inbox placement "
        "depends on recipient mail server policies, DNS (SPF/DKIM/DMARC), and spam filters."
    )
    if warning:
        print(f"\n{warning}")
    print(DIVIDER)


def run_smtp_test() -> int:
    """Execute the complete 6-step SMTP verification workflow."""
    print_banner("SMTP CONFIGURATION TESTER")

    client: Optional[smtplib.SMTP] = None
    try:
        print_step(STEP_LOAD_ENV)
        env_values = load_env_file()
        print_step_status("SUCCESS")

        print_step(STEP_VALIDATE_CONFIG)
        config = validate_config(env_values)
        print_step_status("SUCCESS")

        client, security_warning = connect_and_secure(config)
        authenticate_smtp(client, config)
        message = build_welcome_email(config)
        send_welcome_email(client, config, message)

        print_success_report(config, security_warning)
        return 0
    except SMTPTesterError as err:
        print_failure_report(err)
        return 1
    except KeyboardInterrupt:
        print("\n      CANCELLED (Interrupted by user)")
        return 130
    finally:
        close_smtp_client(client)


def main() -> int:
    """CLI entry point."""
    return run_smtp_test()


if __name__ == "__main__":
    sys.exit(main())

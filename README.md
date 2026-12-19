# SMTP Configuration Tester

A production-ready Python CLI utility for verifying SMTP server connectivity, TLS/SSL security, authentication credentials, and test email submission using settings loaded exclusively from a `.env` file.

---

## Features

- **Provider-agnostic:** Works with Gmail, Outlook / Office 365, Yahoo, Hostinger, cPanel, Amazon SES, Zoho Mail, and any custom SMTP server by editing `.env` only—no code changes required.
- **6-step diagnostic pipeline:** Clearly isolates whether a failure occurred during environment loading, configuration validation, TCP connection & EHLO/HELO handshake, TLS/SSL negotiation, authentication, or email submission.
- **Strict TLS security:** Uses `ssl.create_default_context()` with `CERT_REQUIRED` and hostname verification enabled. Never disables certificate validation and never falls back silently to plaintext when `tls`/`ssl` is configured.
- **Explicit unencrypted mode only:** Supports unencrypted SMTP only when `SMTP_ENCRYPTION=none` is explicitly configured.
- **Credential protection:** Reads credentials exclusively from `.env`, disables `smtplib` wire-level debug logging, excludes secrets from `repr()` output, and redacts passwords/Base64 auth tokens from error diagnostics.
- **Modern multipart email:** Sends a responsive, mobile-friendly HTML welcome test email with a plain-text alternative strictly to `TEST_RECIPIENT`.
- **Actionable error diagnostics:** Distinguishes all common network, TLS/SSL, authentication (`535`), sender/recipient, relay, and quota errors with step-by-step troubleshooting guidance.
- **Browser Web UI (`web_ui.py`):** Localhost-only web interface (`http://127.0.0.1:8000`) to test `.env` credentials and send custom or welcome emails to any recipient address with live 6-step diagnostics and CSRF protection.

---

## Project Structure

```text
SMTP-check/
│
├── .env
├── .env.example
├── .gitignore
├── requirements.txt
├── smtp_tester.py
├── web_ui.py
├── render.yaml
├── templates/
│   └── index.html
└── README.md
```

---

## Prerequisites

- Python **3.8+**
- `pip`

---

## Installation

1. Navigate into the project directory:

```bash
cd SMTP-check
```

2. (Recommended) Create and activate a virtual environment:

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Configuration

Edit `.env` (or copy `.env.example` to `.env`) with your SMTP server details:

```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-app-password

SMTP_ENCRYPTION=tls

SMTP_FROM_EMAIL=your-email@gmail.com
SMTP_FROM_NAME=Mr. Karan Mourya

TEST_RECIPIENT=recipient@gmail.com
```

### Environment Variables Reference

| Variable | Required | Description |
| --- | --- | --- |
| `SMTP_HOST` | Yes | SMTP server hostname or IP address (do not include `smtp://` or `:port`). |
| `SMTP_PORT` | Yes | TCP port (`1`–`65535`). Typically `587` (STARTTLS) or `465` (SSL/TLS). |
| `SMTP_USERNAME` | Yes | SMTP authentication username (often your full email address or SES SMTP username). |
| `SMTP_PASSWORD` | Yes | SMTP password or provider-specific App Password. |
| `SMTP_ENCRYPTION` | Yes | `tls` / `starttls` (explicit TLS), `ssl` / `smtps` (implicit SSL/TLS), or `none` (unencrypted). |
| `SMTP_FROM_EMAIL` | Yes | Sender email address (`MAIL FROM` and `From` header). |
| `SMTP_FROM_NAME` | Yes | Sender display name (e.g., `Mr. Karan Mourya`). |
| `TEST_RECIPIENT` | Yes | Single recipient address for the welcome verification email. |
| `SMTP_TIMEOUT` | No | Socket connection timeout in seconds (defaults to `15`). |

---

## Provider Configuration Examples

Simply update `.env` for your provider without modifying `smtp_tester.py`:

### 1. Gmail / Google Workspace
```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-16-char-app-password
SMTP_ENCRYPTION=tls
SMTP_FROM_EMAIL=your-email@gmail.com
```
- Enable **2-Step Verification** on the Google account and generate an **App Password**.
- Enter the 16-character App Password without spaces.
- Port `465` with `SMTP_ENCRYPTION=ssl` is also supported.

### 2. Outlook / Microsoft 365 (Office 365)
```env
SMTP_HOST=smtp.office365.com
SMTP_PORT=587
SMTP_USERNAME=your-email@yourdomain.com
SMTP_PASSWORD=your-password-or-app-password
SMTP_ENCRYPTION=tls
SMTP_FROM_EMAIL=your-email@yourdomain.com
```
- Ensure **Authenticated SMTP** is enabled for the mailbox in the Microsoft 365 / Exchange Admin Center.
- `SMTP_FROM_EMAIL` generally must match `SMTP_USERNAME` (or a permitted Send-As alias).

### 3. Yahoo Mail
```env
SMTP_HOST=smtp.mail.yahoo.com
SMTP_PORT=587
SMTP_USERNAME=your-email@yahoo.com
SMTP_PASSWORD=your-yahoo-app-password
SMTP_ENCRYPTION=tls
SMTP_FROM_EMAIL=your-email@yahoo.com
```
- Generate a Yahoo **App Password** under Account Security settings; regular account passwords are rejected.
- Port `465` with `SMTP_ENCRYPTION=ssl` is also supported.

### 4. Hostinger
```env
SMTP_HOST=smtp.hostinger.com
SMTP_PORT=465
SMTP_USERNAME=you@yourdomain.com
SMTP_PASSWORD=your-mailbox-password
SMTP_ENCRYPTION=ssl
SMTP_FROM_EMAIL=you@yourdomain.com
```
- Port `587` with `SMTP_ENCRYPTION=tls` may also be used depending on your Hostinger plan.

### 5. cPanel SMTP
```env
SMTP_HOST=mail.yourdomain.com
SMTP_PORT=465
SMTP_USERNAME=you@yourdomain.com
SMTP_PASSWORD=your-mailbox-password
SMTP_ENCRYPTION=ssl
SMTP_FROM_EMAIL=you@yourdomain.com
```
- If `mail.yourdomain.com` triggers a certificate mismatch, check your cPanel **Connect Devices** screen for the hosting server's canonical SSL hostname.

### 6. Amazon SES
```env
SMTP_HOST=email-smtp.us-east-1.amazonaws.com
SMTP_PORT=587
SMTP_USERNAME=AKIA...SES_SMTP_USERNAME
SMTP_PASSWORD=your-ses-smtp-password
SMTP_ENCRYPTION=tls
SMTP_FROM_EMAIL=verified-sender@yourdomain.com
```
- Replace `us-east-1` with your SES AWS region.
- Use **SES SMTP Credentials** generated in the Amazon SES Console (not your AWS Console password or raw IAM Secret Access Key).
- If your account is in the **SES Sandbox**, both `SMTP_FROM_EMAIL` and `TEST_RECIPIENT` must be verified in SES Identities.

### 7. Zoho Mail
```env
SMTP_HOST=smtp.zoho.com
SMTP_PORT=587
SMTP_USERNAME=you@yourdomain.com
SMTP_PASSWORD=your-zoho-password-or-app-password
SMTP_ENCRYPTION=tls
SMTP_FROM_EMAIL=you@yourdomain.com
```
- Use the regional host matching your Zoho account (`smtp.zoho.com`, `smtp.zoho.eu`, `smtp.zoho.in`, `smtp.zoho.com.au`).
- If Two-Factor Authentication is enabled, generate an application-specific password in Zoho Accounts.

### 8. Custom / Self-Hosted SMTP Servers
```env
SMTP_HOST=smtp.internal.example.com
SMTP_PORT=587
SMTP_USERNAME=relay-user
SMTP_PASSWORD=relay-password
SMTP_ENCRYPTION=tls
SMTP_FROM_EMAIL=noreply@example.com
```
- Only use `SMTP_ENCRYPTION=none` for trusted local/internal testing relays (e.g., isolated dev environments) that intentionally do not support TLS.

---

## Execution

### Option A: Command-Line Verification (`smtp_tester.py`)

Run the CLI tester (always sends to `TEST_RECIPIENT` in `.env`):

```bash
python smtp_tester.py
```

### Option B: Browser Mailer UI (`web_ui.py`)

Launch the local web interface to test SMTP connectivity and send custom or welcome emails from your browser to **any** recipient address:

```bash
python web_ui.py
```

Locally, this binds strictly to `127.0.0.1:8000` (or passes `--port 8080` / `--no-browser`) and opens the browser UI automatically. In hosted environments where `PORT` or `RENDER` is set, it binds automatically to `0.0.0.0:$PORT` and exposes `/healthz`.

### Option C: Deploying to Render

1. Create a **Web Service** (not a Static Site—Static Sites look for a publish directory and cannot run Python servers), or deploy directly from [render.yaml](render.yaml).
2. Leave **Root Directory** blank and configure:
   - **Runtime:** `Python 3`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `python web_ui.py --no-browser`
   - **Health Check Path:** `/healthz`
3. Add your `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_ENCRYPTION`, `SMTP_FROM_EMAIL`, `SMTP_FROM_NAME`, and `TEST_RECIPIENT` in Render's **Environment** tab (or upload a Render Secret File at `/etc/secrets/.env`), and set **`UI_ACCESS_KEY`** so unauthorized visitors cannot use your hosted mailer.
4. **Important Render Free Tier Limitation:** Render **Free** Web Services block outbound connections on SMTP ports `25`, `465`, and `587` (causing `Connection timeout`). Outbound SMTP on ports `465` and `587` requires a **paid** Render Web Service (or hosting on a VPS/machine without outbound SMTP blocks).

### Example Successful Output

```text
========================================
       SMTP CONFIGURATION TESTER
========================================

[1/6] Loading environment variables...
      SUCCESS

[2/6] Validating SMTP configuration...
      SUCCESS

[3/6] Connecting to SMTP server...
      SUCCESS

[4/6] Establishing secure connection...
      SUCCESS

[5/6] Authenticating SMTP credentials...
      SUCCESS

[6/6] Sending welcome test email...
      SUCCESS

========================================
          SMTP TEST COMPLETED
========================================

SMTP Host: smtp.gmail.com
SMTP Port: 587
Encryption: STARTTLS
Authentication: SUCCESS
Email Delivery Submission: SUCCESS

From: Mr. Karan Mourya <your-email@gmail.com>
To: recipient@gmail.com

Your SMTP configuration is working correctly!

Note: 'Email Delivery Submission: SUCCESS' confirms the SMTP server
accepted the message for outbound delivery. Final inbox placement
depends on recipient mail server policies, DNS (SPF/DKIM/DMARC), and spam filters.
========================================
```

---

## Authentication vs. Email Submission vs. Delivery

- **SMTP Authentication (`[5/6]`):** Verifies that your `SMTP_USERNAME` and `SMTP_PASSWORD` were accepted by the server (`235 Authentication successful`).
- **Email Delivery Submission (`[6/6]`):** Verifies that the SMTP server accepted the sender, `TEST_RECIPIENT`, and message payload for outbound processing (`250 OK`).
- **Final Inbox Delivery:** Passing SMTP submission does **not** guarantee the email reached the recipient's primary inbox. Downstream delivery depends on recipient server filtering, greylisting, and your domain's DNS authentication records (**SPF**, **DKIM**, and **DMARC**).

---

## Troubleshooting Guide

| Error | Common Cause | How to Fix |
| --- | --- | --- |
| **Incorrect SMTP username/password** | Typo in credentials, non-email username, or 2FA blocking normal password. | Double-check `.env`, use full email address if required, and generate an App Password for 2FA accounts. |
| **Authentication rejected (535)** | Server explicitly returned `535` invalid credentials or disabled SMTP AUTH. | Use an App Password (Gmail/Yahoo/Zoho), enable Authenticated SMTP (Office 365), or use SES SMTP credentials (Amazon SES). |
| **SMTP server unavailable** | `421` error, server maintenance, IP rate limit, or unexpected disconnect. | Check provider status, verify your IP is not blocklisted, and wait briefly before retrying. |
| **Connection timeout** | Firewall/ISP blocking outbound port (`25`/`465`/`587`) or encryption/port mismatch. | Allow outbound port in firewall, verify `tls` (587) vs `ssl` (465), or raise `SMTP_TIMEOUT`. |
| **Connection refused** | Wrong port or SMTP daemon not listening on `SMTP_HOST:SMTP_PORT`. | Confirm the server port (`587` or `465`) and ensure the service/security group allows traffic. |
| **SSL certificate verification failure** | Hostname mismatch, expired cert, wrong system clock, or untrusted private CA. | Use the exact hostname matching the server's SSL cert, sync system time, and install private CA certs into the OS trust store. |
| **TLS handshake failure** | `WRONG_VERSION_NUMBER`, missing `STARTTLS`, or unsupported legacy TLS version. | Pair `SMTP_ENCRYPTION=tls` with `587` and `SMTP_ENCRYPTION=ssl` with `465`; confirm TLS 1.2+ support. |
| **Invalid SMTP host** | Embedded `smtp://` or `:port`, whitespace, or unresolvable DNS hostname. | Put only the hostname/IP in `SMTP_HOST` and verify DNS resolution. |
| **Invalid SMTP port** | Non-numeric port or port outside `1`–`65535`. | Set `SMTP_PORT` to a valid integer port such as `587` or `465`. |
| **Sender address rejected** | `SMTP_FROM_EMAIL` doesn't match `SMTP_USERNAME` or isn't verified. | Set `SMTP_FROM_EMAIL` to your authenticated address/alias or verify it in SES. |
| **Recipient address rejected** | Invalid `TEST_RECIPIENT` mailbox or Amazon SES Sandbox restriction. | Verify `TEST_RECIPIENT` spelling and verify the recipient email in SES Sandbox mode. |
| **SMTP relay denied** | Server blocks relaying to external domains without valid auth/IP permission. | Authenticate on a submission port (`587`/`465`) or confirm relay permissions with your admin. |
| **Sending quota exceeded** | Account reached hourly, daily, or per-second rate limit. | Wait for the quota window to reset and check provider limits. |

---

## Security Practices Implemented

- **No hardcoded credentials:** All settings and secrets live in `.env` (which is excluded via `.gitignore`).
- **Strict `.env` loading:** Credentials are parsed exclusively from `.env`, preventing unintended fallback to stale shell environment variables.
- **No password logging:** Passwords are never printed, logged, or included in exception representations, and `smtplib` wire debugging remains disabled.
- **Verified TLS only:** Certificate and hostname checks (`CERT_REQUIRED` + `check_hostname=True`) are always enforced for encrypted modes.
- **Single-recipient isolation:** Messages are addressed and submitted exclusively to `TEST_RECIPIENT`.

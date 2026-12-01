"""Outbound email. When SMTP is not configured, callers fall back to showing a one-time link to
the administrator who triggered the action; links are never written to logs or the database."""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

from .config import get_settings

log = logging.getLogger("emprit.email")


def configured() -> bool:
    return get_settings().smtp_configured


def send(to: str, subject: str, body: str, attachments: list[tuple[str, str, bytes]] | None = None) -> bool:
    s = get_settings()
    if not s.smtp_configured:
        return False
    msg = EmailMessage()
    msg["From"] = s.smtp_from
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    for name, mime, content in attachments or []:
        maintype, _, subtype = mime.partition("/")
        msg.add_attachment(content, maintype=maintype, subtype=subtype, filename=name)
    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15) as smtp:  # type: ignore[arg-type]
            if s.smtp_starttls:
                smtp.starttls(context=ssl.create_default_context())
            if s.smtp_username:
                smtp.login(s.smtp_username, s.smtp_password or "")
            smtp.send_message(msg)
        return True
    except (OSError, smtplib.SMTPException) as exc:
        log.warning("email delivery failed: %s", type(exc).__name__)
        return False


def _name() -> str:
    from .branding import product_name

    return product_name()


def invitation_body(full_name: str, organization: str | None, url: str, hours: int) -> str:
    org = f" for {organization}" if organization else ""
    return (
        f"Hello {full_name},\n\nAn EMPRIT account has been created for you{org}.\n\n"
        f"Activate your account (link valid for {hours} hours, single use):\n{url}\n\n"
        "You will set your own password and enrol multi-factor authentication.\n"
        "If you did not expect this message, ignore it and inform your security team.\n"
    )


def reset_body(full_name: str, url: str, minutes: int) -> str:
    return (
        f"Hello {full_name},\n\nA password reset was requested for your EMPRIT account.\n\n"
        f"Reset link (valid for {minutes} minutes, single use):\n{url}\n\n"
        "Your multi-factor authentication is unchanged. If you did not request this, ignore this "
        "message and inform your security team.\n"
    )

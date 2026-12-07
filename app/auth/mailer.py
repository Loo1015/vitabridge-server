from __future__ import annotations

import asyncio
import html
import logging
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formataddr
from typing import Protocol

import httpx

from app.config import Settings

LOG = logging.getLogger("vitabridge.mailer")


class MailDeliveryError(RuntimeError):
    """Raised when an upstream mail provider fails to accept a verification email."""


class Mailer(Protocol):
    async def send_verification_code(
        self,
        *,
        to_email: str,
        code: str,
        purpose: str,
        ttl_minutes: int,
        locale: str = "zh",
    ) -> None: ...


def _reject_crlf(value: str, field_name: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"Invalid control character in {field_name}.")
    return value


def build_verification_email(
    *,
    code: str,
    purpose: str,
    ttl_minutes: int,
    locale: str = "zh",
) -> tuple[str, str, str]:
    """Returns (subject, plain_text, html_body) without external tracking links or pixels."""
    is_zh = (locale or "zh").strip().lower().startswith("zh")
    safe_code = html.escape(code)

    if is_zh:
        action = "重置密码" if purpose == "reset_password" else "注册云端账号"
        subject = f"[VitaBridge] {action}验证码：{code}"
        text = (
            f"您好，\n\n"
            f"您正在使用 VitaBridge {action}，验证码为：\n\n"
            f"    {code}\n\n"
            f"验证码 {ttl_minutes} 分钟内有效，请勿向他人泄露。\n"
            f"如果这不是您的操作，请直接忽略此邮件。\n\n"
            f"— VitaBridge"
        )
        html_body = (
            "<!doctype html><html><body style=\"margin:0;padding:24px;background:#F2F5F7;"
            "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC',"
            "'Microsoft YaHei',sans-serif;color:#11212B;\">"
            "<div style=\"max-width:460px;margin:0 auto;background:#FFFFFF;border-radius:16px;"
            "padding:28px 24px;border:1px solid #E3EAEE;\">"
            "<div style=\"font-size:15px;font-weight:700;color:#0E8A7D;letter-spacing:0.02em;\">"
            "VitaBridge</div>"
            f"<h2 style=\"margin:12px 0 8px;font-size:19px;font-weight:600;\">{action}验证码</h2>"
            "<p style=\"margin:0 0 18px;font-size:14px;line-height:1.6;color:#475B66;\">"
            "请在 App 中输入以下 6 位数字验证码以完成验证：</p>"
            "<div style=\"margin:0 0 18px;padding:14px 16px;background:#F2F5F7;border-radius:12px;"
            "text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
            f"font-size:28px;font-weight:700;letter-spacing:0.28em;color:#11212B;\">{safe_code}</div>"
            f"<p style=\"margin:0;font-size:12px;line-height:1.6;color:#6D7F8A;\">"
            f"验证码 {ttl_minutes} 分钟内有效，且仅可使用一次。请勿泄露给任何人；如非本人操作，请直接忽略本邮件。</p>"
            "</div></body></html>"
        )
        return subject, text, html_body

    action = "reset your password" if purpose == "reset_password" else "create your account"
    subject_tag = "Password reset code" if purpose == "reset_password" else "Verification code"
    subject = f"[VitaBridge] {subject_tag}: {code}"
    text = (
        f"Hello,\n\n"
        f"Use this 6-digit code to {action} on VitaBridge:\n\n"
        f"    {code}\n\n"
        f"This code expires in {ttl_minutes} minutes and can only be used once.\n"
        f"If you did not request this, you can safely ignore this email.\n\n"
        f"— VitaBridge"
    )
    html_body = (
        "<!doctype html><html><body style=\"margin:0;padding:24px;background:#F2F5F7;"
        "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#11212B;\">"
        "<div style=\"max-width:460px;margin:0 auto;background:#FFFFFF;border-radius:16px;"
        "padding:28px 24px;border:1px solid #E3EAEE;\">"
        "<div style=\"font-size:15px;font-weight:700;color:#0E8A7D;\">VitaBridge</div>"
        f"<h2 style=\"margin:12px 0 8px;font-size:19px;font-weight:600;\">{subject_tag}</h2>"
        f"<p style=\"margin:0 0 18px;font-size:14px;line-height:1.6;color:#475B66;\">"
        f"Enter the 6-digit code below in the app to {action}:</p>"
        "<div style=\"margin:0 0 18px;padding:14px 16px;background:#F2F5F7;border-radius:12px;"
        "text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
        f"font-size:28px;font-weight:700;letter-spacing:0.28em;color:#11212B;\">{safe_code}</div>"
        f"<p style=\"margin:0;font-size:12px;line-height:1.6;color:#6D7F8A;\">"
        f"Expires in {ttl_minutes} minutes (single use). Never share this code. "
        "If you did not request it, simply ignore this email.</p>"
        "</div></body></html>"
    )
    return subject, text, html_body


@dataclass(frozen=True)
class RecordedMail:
    to_email: str
    code: str
    purpose: str
    ttl_minutes: int
    locale: str
    subject: str


class ConsoleMailer:
    """Development/test mailer. Records sent messages in memory and logs to console in dev."""

    def __init__(self, *, log_code: bool = False) -> None:
        self._log_code = log_code
        self.sent: list[RecordedMail] = []

    async def send_verification_code(
        self,
        *,
        to_email: str,
        code: str,
        purpose: str,
        ttl_minutes: int,
        locale: str = "zh",
    ) -> None:
        _reject_crlf(to_email, "to_email")
        subject, _, _ = build_verification_email(
            code=code, purpose=purpose, ttl_minutes=ttl_minutes, locale=locale
        )
        self.sent.append(
            RecordedMail(
                to_email=to_email,
                code=code,
                purpose=purpose,
                ttl_minutes=ttl_minutes,
                locale=locale,
                subject=subject,
            )
        )
        if len(self.sent) > 200:
            self.sent = self.sent[-200:]
        if self._log_code:
            LOG.info(
                "[DEV CONSOLE MAIL] purpose=%s code=%s ttl=%dm",
                purpose,
                code,
                ttl_minutes,
            )
        else:
            LOG.info("[CONSOLE MAIL] purpose=%s ttl=%dm recorded", purpose, ttl_minutes)


class SmtpMailer:
    """Standard SMTP mailer compatible with Aliyun DirectMail (465 SSL), Brevo, AWS SES, etc."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        mail_from: str,
        mail_from_name: str = "VitaBridge",
        use_ssl: bool = True,
        use_starttls: bool = False,
        timeout_seconds: int = 15,
    ) -> None:
        self._host = _reject_crlf(host.strip(), "smtp_host")
        self._port = port
        self._username = _reject_crlf(username.strip(), "smtp_username")
        self._password = password
        self._mail_from = _reject_crlf(mail_from.strip(), "mail_from")
        self._mail_from_name = _reject_crlf(mail_from_name.strip() or "VitaBridge", "mail_from_name")
        self._use_ssl = use_ssl
        self._use_starttls = use_starttls
        self._timeout = timeout_seconds

    def _send_sync(self, *, to_email: str, subject: str, text: str, html_body: str) -> None:
        msg = EmailMessage()
        msg["From"] = formataddr((self._mail_from_name, self._mail_from))
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.set_content(text, charset="utf-8")
        msg.add_alternative(html_body, subtype="html", charset="utf-8")

        ctx = ssl.create_default_context()
        if self._use_ssl:
            with smtplib.SMTP_SSL(
                self._host, self._port, timeout=self._timeout, context=ctx
            ) as smtp:
                if self._username:
                    smtp.login(self._username, self._password)
                smtp.send_message(msg, from_addr=self._mail_from, to_addrs=[to_email])
        else:
            with smtplib.SMTP(self._host, self._port, timeout=self._timeout) as smtp:
                smtp.ehlo()
                if self._use_starttls:
                    smtp.starttls(context=ctx)
                    smtp.ehlo()
                if self._username:
                    smtp.login(self._username, self._password)
                smtp.send_message(msg, from_addr=self._mail_from, to_addrs=[to_email])

    async def send_verification_code(
        self,
        *,
        to_email: str,
        code: str,
        purpose: str,
        ttl_minutes: int,
        locale: str = "zh",
    ) -> None:
        clean_to = _reject_crlf(to_email.strip(), "to_email")
        subject, text, html_body = build_verification_email(
            code=code, purpose=purpose, ttl_minutes=ttl_minutes, locale=locale
        )
        try:
            await asyncio.to_thread(
                self._send_sync,
                to_email=clean_to,
                subject=subject,
                text=text,
                html_body=html_body,
            )
        except Exception as exc:
            # Never log recipient email, password, or OTP code.
            LOG.warning(
                "SMTP delivery failed: host=%s port=%d err=%s",
                self._host,
                self._port,
                type(exc).__name__,
            )
            raise MailDeliveryError("Unable to send verification email via SMTP.") from exc


class ResendMailer:
    """HTTPS API mailer for Resend (`https://api.resend.com/emails`) reusing httpx."""

    def __init__(
        self,
        *,
        api_key: str,
        mail_from: str,
        mail_from_name: str = "VitaBridge",
        api_base: str = "https://api.resend.com",
        timeout_seconds: int = 15,
    ) -> None:
        self._api_key = api_key.strip()
        self._mail_from = _reject_crlf(mail_from.strip(), "mail_from")
        self._mail_from_name = _reject_crlf(mail_from_name.strip() or "VitaBridge", "mail_from_name")
        self._api_base = api_base.strip().rstrip("/")
        self._timeout = timeout_seconds

    async def send_verification_code(
        self,
        *,
        to_email: str,
        code: str,
        purpose: str,
        ttl_minutes: int,
        locale: str = "zh",
    ) -> None:
        clean_to = _reject_crlf(to_email.strip(), "to_email")
        subject, text, html_body = build_verification_email(
            code=code, purpose=purpose, ttl_minutes=ttl_minutes, locale=locale
        )
        payload = {
            "from": formataddr((self._mail_from_name, self._mail_from)),
            "to": [clean_to],
            "subject": subject,
            "text": text,
            "html": html_body,
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._api_base}/emails",
                    json=payload,
                    headers=headers,
                )
            if resp.status_code >= 300:
                LOG.warning("Resend API delivery failed: status=%d", resp.status_code)
                raise MailDeliveryError(
                    f"Resend API returned HTTP {resp.status_code}."
                )
        except MailDeliveryError:
            raise
        except Exception as exc:
            LOG.warning("Resend API delivery failed: err=%s", type(exc).__name__)
            raise MailDeliveryError("Unable to send verification email via Resend.") from exc


def build_mailer(settings: Settings) -> Mailer:
    provider = settings.mail_provider.strip().lower()
    if provider == "smtp":
        return SmtpMailer(
            host=settings.smtp_host,
            port=settings.smtp_port,
            username=settings.smtp_username,
            password=settings.smtp_password,
            mail_from=settings.mail_from,
            mail_from_name=settings.mail_from_name,
            use_ssl=settings.smtp_use_ssl,
            use_starttls=settings.smtp_use_starttls,
            timeout_seconds=settings.smtp_timeout_seconds,
        )
    if provider == "resend":
        return ResendMailer(
            api_key=settings.resend_api_key,
            mail_from=settings.mail_from,
            mail_from_name=settings.mail_from_name,
            api_base=settings.resend_api_base,
            timeout_seconds=settings.smtp_timeout_seconds,
        )
    if provider == "console":
        return ConsoleMailer(log_code=settings.app_env.lower() == "development")
    raise ValueError(f"Unsupported MAIL_PROVIDER: {settings.mail_provider!r}")

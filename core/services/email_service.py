import os
import requests
from django.conf import settings
from django.core.mail import send_mail
from django.core.cache import cache


def store_login_code(email: str, code: str, ttl_seconds: int = 900) -> None:
    """Store a login verification code for a user email with a TTL (default 15 minutes)."""
    key = f"login_code:{email}"
    cache.set(key, code, timeout=ttl_seconds)


def get_login_code(email: str) -> str | None:
    """Retrieve a stored login verification code for a user email."""
    key = f"login_code:{email}"
    return cache.get(key)


def delete_login_code(email: str) -> None:
    """Delete a stored login verification code for a user email."""
    key = f"login_code:{email}"
    cache.delete(key)


def send_verification_email(email: str, code: str) -> None:
    """
    Send a login verification code to the given email.
    """
    api_key = os.getenv("MAILGUN_API_KEY")
    endpoint = os.getenv("MAILGUN_ENDPOINT")
    from_email = os.getenv("MAILGUN_FROM")

    if api_key and endpoint:
        try:
            requests.post(
                f"{endpoint}",
                auth=("api", api_key),
                data={
                    "from": from_email,
                    "to": email,
                    "subject": "Your Verification Code",
                    "text": f"Your login verification code is: {code}",
                },
            )
            return
        except Exception:
            pass

    # Fallback: use Django's email backend (console in current settings)
    send_mail(
        subject="Your Verification Code",
        message=f"Your login verification code is: {code}",
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[email],
    )

def send_mailgun_reset_email(email, code):
    """
    Sends a password reset OTP using the Mailgun API.
    Ensure MAILGUN_API_KEY and MAILGUN_DOMAIN are in your settings.py
    """
    return requests.post(
        f"https://api.mailgun.net/v3/{settings.MAILGUN_DOMAIN}/messages",
        auth=("api", settings.MAILGUN_API_KEY),
        data={
            "from": f"CyberGuard Support <noreply@{settings.MAILGUN_DOMAIN}>",
            "to": [email],
            "subject": "Your Password Reset Code",
            "text": f"Your password reset code is: {code}\n\nThis code expires in 15 minutes. "
                    f"Warning: Resetting your password may result in the loss of your previously encrypted chat history."
        }
    )

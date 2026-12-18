"""Application configuration for CloudBank Analytics (INR)."""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal, InvalidOperation
import os

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass


def _parse_decimal(env_name: str, default: str) -> Decimal:
    """Parse a positive Decimal value from an environment variable safely."""
    raw = os.getenv(env_name, default).strip()
    try:
        value = Decimal(raw)
        if value <= Decimal("0"):
            return Decimal(default)
        return value
    except (InvalidOperation, ValueError):
        return Decimal(default)


def _parse_int(env_name: str, default: int) -> int:
    """Parse a positive integer from an environment variable safely."""
    raw = os.getenv(env_name, str(default)).strip()
    try:
        value = int(raw)
        return value if value > 0 else default
    except ValueError:
        return default


class Config:
    """Central configuration loaded from environment variables."""

    FLASK_ENV: str = os.getenv("FLASK_ENV", "production")
    DEBUG: bool = FLASK_ENV == "development"
    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-only-change-in-production-cloudbank-inr")

    # Session security
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"
    SESSION_COOKIE_SECURE: bool = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME: timedelta = timedelta(hours=8)

    # AWS settings (IAM Role authentication; no hardcoded access keys)
    AWS_REGION: str = os.getenv("AWS_REGION", "ap-south-1")
    DYNAMODB_USERS_TABLE: str = os.getenv("DYNAMODB_USERS_TABLE", "CloudBank_Users")
    DYNAMODB_TRANSACTIONS_TABLE: str = os.getenv(
        "DYNAMODB_TRANSACTIONS_TABLE", "CloudBank_Transactions"
    )
    DYNAMODB_ENDPOINT_URL: str | None = os.getenv("DYNAMODB_ENDPOINT_URL", "").strip() or None
    SNS_TOPIC_ARN: str = os.getenv("SNS_TOPIC_ARN", "").strip()

    # Currency & Indian Compliance thresholds
    CURRENCY_CODE: str = "INR"
    CURRENCY_SYMBOL: str = "₹"
    SUSPICIOUS_THRESHOLD_INR: Decimal = _parse_decimal("SUSPICIOUS_THRESHOLD_INR", "50000")
    RAPID_TX_WINDOW_MINUTES: int = _parse_int("RAPID_TX_WINDOW_MINUTES", 5)
    RAPID_TX_MAX_COUNT: int = _parse_int("RAPID_TX_MAX_COUNT", 3)
    RAPID_TX_CUMULATIVE_INR: Decimal = _parse_decimal("RAPID_TX_CUMULATIVE_INR", "100000")

    # Optional invite code for registering analyst accounts
    ANALYST_REGISTRATION_CODE: str = os.getenv("ANALYST_REGISTRATION_CODE", "").strip()

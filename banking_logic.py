"""Core banking operations, INR precision math, and compliance rules."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import logging
import re
import secrets
from typing import Any
import uuid

from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError
from werkzeug.security import check_password_hash, generate_password_hash

from aws_services import AWSServiceFactory, format_inr
from config import Config

logger = logging.getLogger(__name__)

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ACCOUNT_ID_REGEX = re.compile(r"^\d{10}$")
VALID_ROLES = {"customer", "analyst"}
VALID_TX_TYPES = {"DEPOSIT", "WITHDRAWAL", "TRANSFER_IN", "TRANSFER_OUT"}


class BankingError(Exception):
    """Base exception for CloudBank domain errors."""


class ValidationError(BankingError):
    """Raised when user input fails validation."""


class AuthenticationError(BankingError):
    """Raised when login credentials are invalid or account is inactive."""


class AccountNotFoundError(BankingError):
    """Raised when a target account does not exist or is inactive."""


class InsufficientFundsError(BankingError):
    """Raised when an account lacks sufficient INR balance for an operation."""


class DuplicateAccountError(BankingError):
    """Raised when registration conflicts with an existing email or account ID."""


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    """Format a UTC datetime as an ISO-8601 string with microsecond precision."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_inr_amount(raw_amount: Any) -> Decimal:
    """Parse and validate a positive INR amount as a 2-decimal Decimal.

    Rejects non-numeric values, non-positive values, and values with more than
    two fractional digits (sub-paisa precision).
    """
    if raw_amount is None:
        raise ValidationError("Amount is required.")

    raw_str = str(raw_amount).strip().replace(",", "").replace("₹", "")
    if not raw_str:
        raise ValidationError("Amount is required.")

    try:
        amount = Decimal(raw_str)
    except (InvalidOperation, ValueError) as exc:
        raise ValidationError("Enter a valid INR numeric amount.") from exc

    if not amount.is_finite():
        raise ValidationError("Enter a finite INR numeric amount.")

    exponent = amount.as_tuple().exponent
    if isinstance(exponent, int) and exponent < -2:
        raise ValidationError("INR amounts support at most 2 decimal places (paise).")

    quantized = amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    if quantized <= Decimal("0.00"):
        raise ValidationError("Amount must be greater than ₹0.00.")

    if quantized > Decimal("1000000000.00"):
        raise ValidationError("Single transaction cannot exceed ₹1,00,00,00,000.00.")

    return quantized


def validate_account_id(account_id: str) -> str:
    """Validate and normalize a 10-digit Indian-style bank account number."""
    cleaned = (account_id or "").strip()
    if not ACCOUNT_ID_REGEX.match(cleaned):
        raise ValidationError("Account number must be a valid 10-digit number.")
    return cleaned


def _sanitize_user(user_item: dict[str, Any] | None) -> dict[str, Any] | None:
    """Remove sensitive fields such as password_hash before returning user dicts."""
    if not user_item:
        return None
    sanitized = dict(user_item)
    sanitized.pop("password_hash", None)
    if "balance" in sanitized:
        sanitized["balance"] = Decimal(str(sanitized["balance"])).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
    return sanitized


def _scan_all(table: Any) -> list[dict[str, Any]]:
    """Scan an entire DynamoDB table with automatic pagination."""
    items: list[dict[str, Any]] = []
    response = table.scan()
    items.extend(response.get("Items", []))
    while "LastEvaluatedKey" in response:
        response = table.scan(ExclusiveStartKey=response["LastEvaluatedKey"])
        items.extend(response.get("Items", []))
    return items


class BankingService:
    """High-level service coordinating authentication, INR ledger, and compliance."""

    def __init__(
        self,
        aws_services: AWSServiceFactory | None = None,
        app_config: type[Config] | Config = Config,
    ) -> None:
        self.config = app_config
        self.aws = aws_services or AWSServiceFactory(app_config=app_config)

    # ------------------------------------------------------------------
    # Authentication & Account Management
    # ------------------------------------------------------------------

    def _find_user_by_email(self, email: str) -> dict[str, Any] | None:
        """Look up a user via the email-index GSI."""
        normalized = email.strip().lower()
        try:
            resp = self.aws.users_table.query(
                IndexName="email-index",
                KeyConditionExpression=Key("email").eq(normalized),
                Limit=1,
            )
            items = resp.get("Items", [])
            return items[0] if items else None
        except ClientError as exc:
            logger.error("DynamoDB error querying email-index: %s", exc)
            raise BankingError("Unable to verify email availability. Please try again.") from exc

    def _generate_account_number(self) -> str:
        """Generate a 10-digit Indian-style account number starting with 1000."""
        suffix = secrets.randbelow(1_000_000)
        return f"1000{suffix:06d}"

    def register_user(
        self,
        full_name: str,
        email: str,
        password: str,
        role: str = "customer",
        analyst_code: str = "",
    ) -> dict[str, Any]:
        """Register a new customer or analyst with a unique 10-digit INR account."""
        clean_name = (full_name or "").strip()
        clean_email = (email or "").strip().lower()
        clean_role = (role or "customer").strip().lower()

        if len(clean_name) < 2 or len(clean_name) > 100:
            raise ValidationError("Full name must be between 2 and 100 characters.")
        if not EMAIL_REGEX.match(clean_email):
            raise ValidationError("Please enter a valid email address.")
        if not password or len(password) < 8:
            raise ValidationError("Password must be at least 8 characters long.")
        if clean_role not in VALID_ROLES:
            raise ValidationError("Invalid account role selected.")

        required_code = (self.config.ANALYST_REGISTRATION_CODE or "").strip()
        if clean_role == "analyst" and required_code and analyst_code.strip() != required_code:
            raise ValidationError("Invalid analyst registration authorization code.")

        if self._find_user_by_email(clean_email) is not None:
            raise DuplicateAccountError("An account with this email address already exists.")

        password_hash = generate_password_hash(password)
        created_at = format_utc_iso(utc_now())

        for _ in range(5):
            account_id = self._generate_account_number()
            user_item = {
                "account_id": account_id,
                "full_name": clean_name,
                "email": clean_email,
                "password_hash": password_hash,
                "role": clean_role,
                "balance": Decimal("0.00"),
                "currency": self.config.CURRENCY_CODE,
                "created_at": created_at,
                "status": "ACTIVE",
            }
            try:
                self.aws.users_table.put_item(
                    Item=user_item,
                    ConditionExpression="attribute_not_exists(account_id)",
                )
                logger.info("Registered new %s account %s", clean_role, account_id)
                return _sanitize_user(user_item)  # type: ignore[return-value]
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == "ConditionalCheckFailedException":
                    continue
                logger.error("DynamoDB error creating user: %s", exc)
                raise BankingError("Failed to create account due to a database error.") from exc

        raise BankingError("Could not allocate a unique account number. Please retry.")

    def authenticate_user(self, identifier: str, password: str) -> dict[str, Any]:
        """Authenticate a user by email address or 10-digit account ID."""
        clean_id = (identifier or "").strip()
        if not clean_id or not password:
            raise ValidationError("Email/Account ID and password are required.")

        user_item: dict[str, Any] | None = None
        if ACCOUNT_ID_REGEX.match(clean_id):
            try:
                resp = self.aws.users_table.get_item(Key={"account_id": clean_id})
                user_item = resp.get("Item")
            except ClientError as exc:
                logger.error("DynamoDB error fetching user %s: %s", clean_id, exc)
                raise BankingError("Authentication service unavailable.") from exc
        else:
            user_item = self._find_user_by_email(clean_id)

        if not user_item or not check_password_hash(user_item.get("password_hash", ""), password):
            raise AuthenticationError("Invalid account credentials.")

        if user_item.get("status") != "ACTIVE":
            raise AuthenticationError("This account is currently suspended or inactive.")

        return _sanitize_user(user_item)  # type: ignore[return-value]

    def get_user(self, account_id: str) -> dict[str, Any]:
        """Fetch sanitized user details by 10-digit account ID."""
        clean_id = validate_account_id(account_id)
        try:
            resp = self.aws.users_table.get_item(Key={"account_id": clean_id})
        except ClientError as exc:
            logger.error("DynamoDB error getting user %s: %s", clean_id, exc)
            raise BankingError("Unable to retrieve account details.") from exc

        user_item = resp.get("Item")
        if not user_item:
            raise AccountNotFoundError(f"Account {clean_id} was not found.")
        return _sanitize_user(user_item)  # type: ignore[return-value]

    # ------------------------------------------------------------------
    # Suspicious Activity & Compliance Rules
    # ------------------------------------------------------------------

    def _query_recent_transactions(self, account_id: str, since_iso: str) -> list[dict[str, Any]]:
        """Query an account's transactions since a UTC ISO-8601 timestamp."""
        items: list[dict[str, Any]] = []
        kwargs: dict[str, Any] = {
            "KeyConditionExpression": Key("account_id").eq(account_id)
            & Key("timestamp").gte(since_iso),
        }
        try:
            response = self.aws.transactions_table.query(**kwargs)
            items.extend(response.get("Items", []))
            while "LastEvaluatedKey" in response:
                kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]
                response = self.aws.transactions_table.query(**kwargs)
                items.extend(response.get("Items", []))
            return items
        except ClientError as exc:
            logger.warning("Could not query recent transactions for %s: %s", account_id, exc)
            return []

    def evaluate_compliance(
        self,
        account_id: str,
        tx_type: str,
        amount: Decimal,
        now_dt: datetime,
        check_velocity: bool = True,
    ) -> tuple[bool, str]:
        """Evaluate a transaction against Indian INR compliance & velocity rules."""
        reasons: list[str] = []

        threshold = self.config.SUSPICIOUS_THRESHOLD_INR
        if amount >= threshold:
            reasons.append(
                f"Single transaction ({format_inr(amount)}) meets or exceeds "
                f"{format_inr(threshold)} regulatory threshold"
            )

        if check_velocity:
            window_minutes = self.config.RAPID_TX_WINDOW_MINUTES
            window_start = format_utc_iso(now_dt - timedelta(minutes=window_minutes))
            recent = self._query_recent_transactions(account_id, window_start)

            total_in_window = len(recent) + 1
            if total_in_window >= self.config.RAPID_TX_MAX_COUNT:
                reasons.append(
                    f"High-frequency activity: {total_in_window} transactions within "
                    f"{window_minutes} minutes"
                )

            cumulative = sum(
                (Decimal(str(tx.get("amount", "0"))) for tx in recent),
                Decimal("0.00"),
            ) + amount
            cum_limit = self.config.RAPID_TX_CUMULATIVE_INR
            if cumulative >= cum_limit and amount < threshold:
                reasons.append(
                    f"Cumulative {window_minutes}-minute volume ({format_inr(cumulative)}) "
                    f"exceeds {format_inr(cum_limit)} velocity threshold"
                )

        if reasons:
            return True, "; ".join(reasons)
        return False, ""

    def _allocate_unique_timestamp(self, account_id: str, base_dt: datetime) -> str:
        """Return a unique ISO-8601 UTC timestamp sort key for an account."""
        candidate = format_utc_iso(base_dt)
        try:
            resp = self.aws.transactions_table.get_item(
                Key={"account_id": account_id, "timestamp": candidate},
                ProjectionExpression="account_id",
            )
            if "Item" not in resp:
                return candidate
        except ClientError:
            return candidate

        for offset_us in range(1, 20):
            candidate = format_utc_iso(base_dt + timedelta(microseconds=offset_us))
            try:
                resp = self.aws.transactions_table.get_item(
                    Key={"account_id": account_id, "timestamp": candidate},
                    ProjectionExpression="account_id",
                )
                if "Item" not in resp:
                    return candidate
            except ClientError:
                return candidate
        return format_utc_iso(utc_now() + timedelta(microseconds=secrets.randbelow(999) + 1))

    def _record_transaction(self, tx_item: dict[str, Any]) -> None:
        """Persist a transaction record into CloudBank_Transactions."""
        self.aws.transactions_table.put_item(
            Item=tx_item,
            ConditionExpression="attribute_not_exists(#ts)",
            ExpressionAttributeNames={"#ts": "timestamp"},
        )

    def _adjust_balance_atomic(
        self,
        account_id: str,
        delta: Decimal,
        require_sufficient: bool = False,
    ) -> Decimal:
        """Atomically update an active account's INR balance with ConditionExpression."""
        abs_delta = abs(delta).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        if delta >= Decimal("0"):
            update_expr = "SET balance = balance + :amt"
            condition_expr = "attribute_exists(account_id) AND #status = :active"
            expr_values: dict[str, Any] = {":amt": abs_delta, ":active": "ACTIVE"}
        else:
            update_expr = "SET balance = balance - :amt"
            if require_sufficient:
                condition_expr = (
                    "attribute_exists(account_id) AND #status = :active AND balance >= :amt"
                )
            else:
                condition_expr = "attribute_exists(account_id) AND #status = :active"
            expr_values = {":amt": abs_delta, ":active": "ACTIVE"}

        try:
            resp = self.aws.users_table.update_item(
                Key={"account_id": account_id},
                UpdateExpression=update_expr,
                ConditionExpression=condition_expr,
                ExpressionAttributeNames={"#status": "status"},
                ExpressionAttributeValues=expr_values,
                ReturnValues="UPDATED_NEW",
            )
            new_balance = resp["Attributes"]["balance"]
            return Decimal(str(new_balance)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "ConditionalCheckFailedException":
                if require_sufficient:
                    existing = self.aws.users_table.get_item(Key={"account_id": account_id}).get(
                        "Item"
                    )
                    if not existing:
                        raise AccountNotFoundError(f"Account {account_id} does not exist.") from exc
                    if existing.get("status") != "ACTIVE":
                        raise AccountNotFoundError(f"Account {account_id} is not active.") from exc
                    raise InsufficientFundsError(
                        f"Insufficient balance. Available balance is "
                        f"{format_inr(existing.get('balance', Decimal('0.00')))}."
                    ) from exc
                raise AccountNotFoundError(
                    f"Account {account_id} does not exist or is inactive."
                ) from exc
            logger.error("DynamoDB error updating balance for %s: %s", account_id, exc)
            raise BankingError("Balance update failed due to a database error.") from exc

    # ------------------------------------------------------------------
    # Deposits, Withdrawals & Transfers
    # ------------------------------------------------------------------

    def deposit(
        self,
        account_id: str,
        raw_amount: Any,
        description: str = "",
    ) -> dict[str, Any]:
        """Deposit INR into an account, record the ledger entry, and check compliance."""
        clean_account = validate_account_id(account_id)
        amount = parse_inr_amount(raw_amount)
        clean_desc = (description or "Cash / Online INR Deposit").strip()[:200]

        now_dt = utc_now()
        flagged, flag_reason = self.evaluate_compliance(
            clean_account, "DEPOSIT", amount, now_dt, check_velocity=True
        )
        user = self.get_user(clean_account)
        if user.get("status") != "ACTIVE":
            raise AccountNotFoundError(f"Account {clean_account} is not active.")

        new_balance = self._adjust_balance_atomic(clean_account, amount, require_sufficient=False)
        tx_ts = self._allocate_unique_timestamp(clean_account, now_dt)
        tx_item = {
            "account_id": clean_account,
            "timestamp": tx_ts,
            "transaction_id": str(uuid.uuid4()),
            "type": "DEPOSIT",
            "amount": amount,
            "counterparty_account_id": "SELF",
            "description": clean_desc,
            "flagged": flagged,
            "flag_reason": flag_reason,
        }

        try:
            self._record_transaction(tx_item)
        except (ClientError, BotoCoreError) as exc:
            logger.error("Failed to record deposit tx for %s, rolling back: %s", clean_account, exc)
            try:
                self._adjust_balance_atomic(clean_account, -amount, require_sufficient=False)
            except BankingError as rollback_exc:
                logger.critical(
                    "CRITICAL: Deposit rollback failed for %s (%s): %s",
                    clean_account,
                    amount,
                    rollback_exc,
                )
            raise BankingError("Failed to record deposit transaction. Balance reverted.") from exc

        alert_result = {"sent": False}
        if flagged:
            alert_result = self.aws.publish_suspicious_alert(
                tx_item, account_holder_name=user.get("full_name", "")
            )

        return {
            "balance": new_balance,
            "transaction": tx_item,
            "alert": alert_result,
        }

    def withdraw(
        self,
        account_id: str,
        raw_amount: Any,
        description: str = "",
    ) -> dict[str, Any]:
        """Withdraw INR with conditional overdraft protection and compliance monitoring."""
        clean_account = validate_account_id(account_id)
        amount = parse_inr_amount(raw_amount)
        clean_desc = (description or "INR Withdrawal").strip()[:200]

        now_dt = utc_now()
        flagged, flag_reason = self.evaluate_compliance(
            clean_account, "WITHDRAWAL", amount, now_dt, check_velocity=True
        )
        user = self.get_user(clean_account)

        new_balance = self._adjust_balance_atomic(clean_account, -amount, require_sufficient=True)
        tx_ts = self._allocate_unique_timestamp(clean_account, now_dt)
        tx_item = {
            "account_id": clean_account,
            "timestamp": tx_ts,
            "transaction_id": str(uuid.uuid4()),
            "type": "WITHDRAWAL",
            "amount": amount,
            "counterparty_account_id": "SELF",
            "description": clean_desc,
            "flagged": flagged,
            "flag_reason": flag_reason,
        }

        try:
            self._record_transaction(tx_item)
        except (ClientError, BotoCoreError) as exc:
            logger.error(
                "Failed to record withdrawal tx for %s, rolling back: %s", clean_account, exc
            )
            try:
                self._adjust_balance_atomic(clean_account, amount, require_sufficient=False)
            except BankingError as rollback_exc:
                logger.critical(
                    "CRITICAL: Withdrawal rollback failed for %s (%s): %s",
                    clean_account,
                    amount,
                    rollback_exc,
                )
            raise BankingError("Failed to record withdrawal transaction. Balance reverted.") from exc

        alert_result = {"sent": False}
        if flagged:
            alert_result = self.aws.publish_suspicious_alert(
                tx_item, account_holder_name=user.get("full_name", "")
            )

        return {
            "balance": new_balance,
            "transaction": tx_item,
            "alert": alert_result,
        }

    def transfer(
        self,
        sender_account_id: str,
        recipient_account_id: str,
        raw_amount: Any,
        description: str = "",
    ) -> dict[str, Any]:
        """Transfer INR between two active accounts with conditional debit and rollback."""
        sender_id = validate_account_id(sender_account_id)
        recipient_id = validate_account_id(recipient_account_id)
        if sender_id == recipient_id:
            raise ValidationError("Cannot transfer funds to the same account.")

        amount = parse_inr_amount(raw_amount)
        clean_desc = (description or f"INR Transfer to {recipient_id}").strip()[:200]

        sender = self.get_user(sender_id)
        if sender.get("status") != "ACTIVE":
            raise AccountNotFoundError("Sender account is not active.")

        recipient = self.get_user(recipient_id)
        if recipient.get("status") != "ACTIVE":
            raise AccountNotFoundError(f"Recipient account {recipient_id} is not active.")

        now_dt = utc_now()
        out_flagged, out_reason = self.evaluate_compliance(
            sender_id, "TRANSFER_OUT", amount, now_dt, check_velocity=True
        )
        in_flagged, in_reason = self.evaluate_compliance(
            recipient_id, "TRANSFER_IN", amount, now_dt, check_velocity=False
        )

        # Step 1: Debit sender atomically with balance >= amount check
        sender_new_balance = self._adjust_balance_atomic(
            sender_id, -amount, require_sufficient=True
        )

        # Step 2: Credit recipient; roll back sender debit on failure
        try:
            self._adjust_balance_atomic(recipient_id, amount, require_sufficient=False)
        except BankingError as exc:
            logger.error(
                "Recipient credit failed (%s -> %s, %s), rolling back sender: %s",
                sender_id,
                recipient_id,
                amount,
                exc,
            )
            try:
                self._adjust_balance_atomic(sender_id, amount, require_sufficient=False)
            except BankingError as rollback_exc:
                logger.critical(
                    "CRITICAL: Sender rollback failed for %s (%s): %s",
                    sender_id,
                    amount,
                    rollback_exc,
                )
            raise BankingError(
                "Transfer failed while crediting recipient. Your funds have been restored."
            ) from exc

        # Step 3: Record TRANSFER_OUT and TRANSFER_IN entries; roll back on ledger failure
        tx_ref = str(uuid.uuid4())
        out_ts = self._allocate_unique_timestamp(sender_id, now_dt)
        in_ts = self._allocate_unique_timestamp(recipient_id, now_dt)

        out_tx = {
            "account_id": sender_id,
            "timestamp": out_ts,
            "transaction_id": tx_ref,
            "type": "TRANSFER_OUT",
            "amount": amount,
            "counterparty_account_id": recipient_id,
            "description": clean_desc,
            "flagged": out_flagged,
            "flag_reason": out_reason,
        }
        in_tx = {
            "account_id": recipient_id,
            "timestamp": in_ts,
            "transaction_id": f"{tx_ref}-IN",
            "type": "TRANSFER_IN",
            "amount": amount,
            "counterparty_account_id": sender_id,
            "description": f"Transfer from {sender_id}: {clean_desc}"[:200],
            "flagged": in_flagged,
            "flag_reason": in_reason,
        }

        out_written = False
        try:
            self._record_transaction(out_tx)
            out_written = True
            self._record_transaction(in_tx)
        except (ClientError, BotoCoreError) as exc:
            logger.error("Ledger write failed during transfer %s, rolling back: %s", tx_ref, exc)
            if out_written:
                try:
                    self.aws.transactions_table.delete_item(
                        Key={"account_id": sender_id, "timestamp": out_ts}
                    )
                except (ClientError, BotoCoreError) as del_exc:
                    logger.critical(
                        "CRITICAL: Failed to delete orphaned TRANSFER_OUT %s: %s", tx_ref, del_exc
                    )
            try:
                self._adjust_balance_atomic(recipient_id, -amount, require_sufficient=False)
                self._adjust_balance_atomic(sender_id, amount, require_sufficient=False)
            except BankingError as rollback_exc:
                logger.critical(
                    "CRITICAL: Transfer balance rollback failed for %s: %s", tx_ref, rollback_exc
                )
            raise BankingError(
                "Transfer ledger recording failed. Account balances have been reverted."
            ) from exc

        alert_result = {"sent": False}
        if out_flagged:
            alert_result = self.aws.publish_suspicious_alert(
                out_tx, account_holder_name=sender.get("full_name", "")
            )

        return {
            "balance": sender_new_balance,
            "transaction": out_tx,
            "recipient_transaction": in_tx,
            "recipient_name": recipient.get("full_name", ""),
            "alert": alert_result,
        }

    # ------------------------------------------------------------------
    # History & Analytics Queries
    # ------------------------------------------------------------------

    @staticmethod
    def _filter_transactions(
        items: list[dict[str, Any]],
        tx_type: str | None = None,
        flagged_only: bool = False,
        search_query: str = "",
        start_date: str = "",
        end_date: str = "",
    ) -> list[dict[str, Any]]:
        """Filter and normalize a list of transaction dicts."""
        clean_type = (tx_type or "").strip().upper()
        clean_query = (search_query or "").strip().lower()
        clean_start = (start_date or "").strip()
        clean_end = (end_date or "").strip()

        filtered: list[dict[str, Any]] = []
        for raw in items:
            tx = dict(raw)
            tx["amount"] = Decimal(str(tx.get("amount", "0.00"))).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            tx["flagged"] = bool(tx.get("flagged", False))

            if clean_type and clean_type in VALID_TX_TYPES and tx.get("type") != clean_type:
                continue
            if flagged_only and not tx["flagged"]:
                continue

            ts_date = str(tx.get("timestamp", ""))[:10]
            if clean_start and ts_date < clean_start:
                continue
            if clean_end and ts_date > clean_end:
                continue

            if clean_query:
                haystack = " ".join(
                    [
                        str(tx.get("account_id", "")),
                        str(tx.get("transaction_id", "")),
                        str(tx.get("counterparty_account_id", "")),
                        str(tx.get("description", "")),
                        str(tx.get("flag_reason", "")),
                        str(tx.get("type", "")),
                    ]
                ).lower()
                if clean_query not in haystack:
                    continue

            filtered.append(tx)

        filtered.sort(key=lambda item: str(item.get("timestamp", "")), reverse=True)
        return filtered

    def get_account_transactions(
        self,
        account_id: str,
        tx_type: str | None = None,
        flagged_only: bool = False,
        search_query: str = "",
        start_date: str = "",
        end_date: str = "",
    ) -> list[dict[str, Any]]:
        """Retrieve filtered transactions for a single customer account (newest first)."""
        clean_account = validate_account_id(account_id)
        items: list[dict[str, Any]] = []
        kwargs: dict[str, Any] = {
            "KeyConditionExpression": Key("account_id").eq(clean_account),
            "ScanIndexForward": False,
        }
        try:
            response = self.aws.transactions_table.query(**kwargs)
            items.extend(response.get("Items", []))
            while "LastEvaluatedKey" in response:
                kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]
                response = self.aws.transactions_table.query(**kwargs)
                items.extend(response.get("Items", []))
        except ClientError as exc:
            logger.error("DynamoDB error querying history for %s: %s", clean_account, exc)
            raise BankingError("Unable to load transaction history.") from exc

        return self._filter_transactions(
            items,
            tx_type=tx_type,
            flagged_only=flagged_only,
            search_query=search_query,
            start_date=start_date,
            end_date=end_date,
        )

    def get_system_analytics(
        self,
        tx_type: str | None = None,
        flagged_only: bool = False,
        search_query: str = "",
        start_date: str = "",
        end_date: str = "",
    ) -> dict[str, Any]:
        """Aggregate system-wide INR KPIs, Chart.js series, and filtered transactions."""
        try:
            all_txs = _scan_all(self.aws.transactions_table)
            all_users = _scan_all(self.aws.users_table)
        except ClientError as exc:
            logger.error("DynamoDB scan error in analytics: %s", exc)
            raise BankingError("Unable to load system analytics data.") from exc

        normalized_all = self._filter_transactions(all_txs)

        total_deposits = Decimal("0.00")
        total_withdrawals = Decimal("0.00")
        total_transfer_out = Decimal("0.00")
        total_transfer_in = Decimal("0.00")
        flagged_count = 0

        daily_buckets: dict[str, dict[str, Decimal]] = defaultdict(
            lambda: {
                "DEPOSIT": Decimal("0.00"),
                "WITHDRAWAL": Decimal("0.00"),
                "TRANSFER": Decimal("0.00"),
            }
        )

        for tx in normalized_all:
            amt = tx["amount"]
            kind = tx.get("type", "")
            day = str(tx.get("timestamp", ""))[:10]

            if kind == "DEPOSIT":
                total_deposits += amt
                if day:
                    daily_buckets[day]["DEPOSIT"] += amt
            elif kind == "WITHDRAWAL":
                total_withdrawals += amt
                if day:
                    daily_buckets[day]["WITHDRAWAL"] += amt
            elif kind == "TRANSFER_OUT":
                total_transfer_out += amt
                if day:
                    daily_buckets[day]["TRANSFER"] += amt
            elif kind == "TRANSFER_IN":
                total_transfer_in += amt

            if tx["flagged"]:
                flagged_count += 1

        active_accounts = sum(1 for u in all_users if u.get("status") == "ACTIVE")
        total_system_balance = sum(
            (Decimal(str(u.get("balance", "0.00"))) for u in all_users),
            Decimal("0.00"),
        ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

        sorted_days = sorted(daily_buckets.keys())[-14:]
        chart_data = {
            "volume_by_type": {
                "labels": ["Deposits", "Withdrawals", "Transfers (Out)", "Transfers (In)"],
                "values": [
                    float(total_deposits),
                    float(total_withdrawals),
                    float(total_transfer_out),
                    float(total_transfer_in),
                ],
            },
            "daily_trend": {
                "labels": sorted_days,
                "deposits": [float(daily_buckets[d]["DEPOSIT"]) for d in sorted_days],
                "withdrawals": [float(daily_buckets[d]["WITHDRAWAL"]) for d in sorted_days],
                "transfers": [float(daily_buckets[d]["TRANSFER"]) for d in sorted_days],
            },
        }

        filtered_txs = self._filter_transactions(
            normalized_all,
            tx_type=tx_type,
            flagged_only=flagged_only,
            search_query=search_query,
            start_date=start_date,
            end_date=end_date,
        )

        kpis = {
            "total_deposits": total_deposits,
            "total_withdrawals": total_withdrawals,
            "total_transfer_volume": total_transfer_out,
            "total_volume": (total_deposits + total_withdrawals + total_transfer_out),
            "flagged_count": flagged_count,
            "total_tx_count": len(normalized_all),
            "active_accounts_count": active_accounts,
            "total_system_balance": total_system_balance,
        }

        return {
            "kpis": kpis,
            "chart_data": chart_data,
            "transactions": filtered_txs,
        }

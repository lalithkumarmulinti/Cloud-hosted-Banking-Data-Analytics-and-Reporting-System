"""AWS service clients and helpers for DynamoDB and Amazon SNS."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
import logging
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from config import Config

logger = logging.getLogger(__name__)


def format_inr(value: Decimal | int | float | str | None) -> str:
    """Format a numeric value in Indian Rupee notation (e.g., ₹1,25,000.00).

    Uses Decimal arithmetic exclusively to preserve financial precision.
    """
    if value is None or value == "":
        amount = Decimal("0.00")
    elif isinstance(value, Decimal):
        amount = value
    else:
        amount = Decimal(str(value))

    quantized = amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    negative = quantized < Decimal("0")
    abs_amount = abs(quantized)

    integer_part, decimal_part = f"{abs_amount:.2f}".split(".")

    if len(integer_part) <= 3:
        grouped = integer_part
    else:
        last_three = integer_part[-3:]
        remaining = integer_part[:-3]
        groups: list[str] = []
        while len(remaining) > 2:
            groups.insert(0, remaining[-2:])
            remaining = remaining[:-2]
        if remaining:
            groups.insert(0, remaining)
        grouped = ",".join(groups) + "," + last_three

    prefix = "-₹" if negative else "₹"
    return f"{prefix}{grouped}.{decimal_part}"


class AWSServiceFactory:
    """Factory creating IAM-authenticated boto3 resources and clients."""

    def __init__(self, app_config: type[Config] | Config = Config) -> None:
        self.config = app_config
        self._dynamodb_resource: Any = None
        self._sns_client: Any = None

    @property
    def dynamodb(self) -> Any:
        """Return a cached DynamoDB ServiceResource."""
        if self._dynamodb_resource is None:
            kwargs: dict[str, Any] = {"region_name": self.config.AWS_REGION}
            if self.config.DYNAMODB_ENDPOINT_URL:
                kwargs["endpoint_url"] = self.config.DYNAMODB_ENDPOINT_URL
            self._dynamodb_resource = boto3.resource("dynamodb", **kwargs)
        return self._dynamodb_resource

    @property
    def sns(self) -> Any:
        """Return a cached Amazon SNS client."""
        if self._sns_client is None:
            self._sns_client = boto3.client("sns", region_name=self.config.AWS_REGION)
        return self._sns_client

    @property
    def users_table(self) -> Any:
        """Return the CloudBank_Users DynamoDB Table resource."""
        return self.dynamodb.Table(self.config.DYNAMODB_USERS_TABLE)

    @property
    def transactions_table(self) -> Any:
        """Return the CloudBank_Transactions DynamoDB Table resource."""
        return self.dynamodb.Table(self.config.DYNAMODB_TRANSACTIONS_TABLE)

    def publish_suspicious_alert(
        self,
        transaction: dict[str, Any],
        account_holder_name: str = "",
    ) -> dict[str, Any]:
        """Publish a suspicious transaction alert to Amazon SNS.

        Gracefully handles missing SNS_TOPIC_ARN or AWS errors in local/dev
        environments without interrupting banking workflows.
        """
        topic_arn = (self.config.SNS_TOPIC_ARN or "").strip()
        if not topic_arn:
            logger.warning(
                "SNS_TOPIC_ARN not configured; skipping SNS alert for transaction %s",
                transaction.get("transaction_id"),
            )
            return {"sent": False, "reason": "SNS_TOPIC_ARN not configured"}

        formatted_amount = format_inr(transaction.get("amount", Decimal("0.00")))
        subject = f"[CloudBank Compliance Alert] Flagged {transaction.get('type')} ({formatted_amount})"

        lines = [
            "CloudBank Analytics - Suspicious Activity Detected",
            "---------------------------------------------------",
            f"Transaction ID : {transaction.get('transaction_id')}",
            f"Account ID     : {transaction.get('account_id')}",
        ]
        if account_holder_name:
            lines.append(f"Account Holder : {account_holder_name}")
        lines.extend(
            [
                f"Type           : {transaction.get('type')}",
                f"Amount         : {formatted_amount} (INR)",
                f"Counterparty   : {transaction.get('counterparty_account_id') or 'N/A'}",
                f"Timestamp UTC  : {transaction.get('timestamp')}",
                f"Flag Reason    : {transaction.get('flag_reason')}",
                f"Description    : {transaction.get('description') or 'N/A'}",
            ]
        )
        message = "\n".join(lines)

        try:
            response = self.sns.publish(
                TopicArn=topic_arn,
                Subject=subject[:100],
                Message=message,
            )
            message_id = response.get("MessageId")
            logger.info(
                "Published SNS compliance alert %s for tx %s",
                message_id,
                transaction.get("transaction_id"),
            )
            return {"sent": True, "message_id": message_id}
        except (ClientError, BotoCoreError) as exc:
            logger.error(
                "Failed to publish SNS alert for tx %s: %s",
                transaction.get("transaction_id"),
                exc,
            )
            return {"sent": False, "reason": str(exc)}

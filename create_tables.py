"""Idempotent DynamoDB table provisioning script for CloudBank Analytics."""

from __future__ import annotations

import logging
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from config import Config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)


def _create_table_if_not_exists(dynamodb_client, params: dict) -> None:
    """Create a DynamoDB table if it does not already exist and wait until active."""
    table_name = params["TableName"]
    try:
        dynamodb_client.describe_table(TableName=table_name)
        logger.info("Table '%s' already exists. Skipping creation.", table_name)
        return
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code")
        if error_code != "ResourceNotFoundException":
            raise

    logger.info("Creating DynamoDB table '%s' in region '%s'...", table_name, Config.AWS_REGION)
    dynamodb_client.create_table(**params)
    waiter = dynamodb_client.get_waiter("table_exists")
    waiter.wait(TableName=table_name)
    logger.info("Table '%s' is now ACTIVE.", table_name)


def provision_tables() -> None:
    """Provision CloudBank_Users and CloudBank_Transactions tables in DynamoDB."""
    client_kwargs: dict = {"region_name": Config.AWS_REGION}
    if Config.DYNAMODB_ENDPOINT_URL:
        client_kwargs["endpoint_url"] = Config.DYNAMODB_ENDPOINT_URL

    dynamodb_client = boto3.client("dynamodb", **client_kwargs)

    users_table_params = {
        "TableName": Config.DYNAMODB_USERS_TABLE,
        "KeySchema": [
            {"AttributeName": "account_id", "KeyType": "HASH"},
        ],
        "AttributeDefinitions": [
            {"AttributeName": "account_id", "AttributeType": "S"},
            {"AttributeName": "email", "AttributeType": "S"},
        ],
        "GlobalSecondaryIndexes": [
            {
                "IndexName": "email-index",
                "KeySchema": [
                    {"AttributeName": "email", "KeyType": "HASH"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
        "BillingMode": "PAY_PER_REQUEST",
    }

    transactions_table_params = {
        "TableName": Config.DYNAMODB_TRANSACTIONS_TABLE,
        "KeySchema": [
            {"AttributeName": "account_id", "KeyType": "HASH"},
            {"AttributeName": "timestamp", "KeyType": "RANGE"},
        ],
        "AttributeDefinitions": [
            {"AttributeName": "account_id", "AttributeType": "S"},
            {"AttributeName": "timestamp", "AttributeType": "S"},
        ],
        "BillingMode": "PAY_PER_REQUEST",
    }

    _create_table_if_not_exists(dynamodb_client, users_table_params)
    _create_table_if_not_exists(dynamodb_client, transactions_table_params)
    logger.info("All CloudBank DynamoDB tables provisioned successfully.")


if __name__ == "__main__":
    try:
        provision_tables()
    except (ClientError, BotoCoreError) as exc:
        logger.error("AWS DynamoDB provisioning failed: %s", exc)
        sys.exit(1)

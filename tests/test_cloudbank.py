"""Comprehensive test suite for CloudBank Analytics (INR)."""

from __future__ import annotations

from decimal import Decimal
import re
import sys
from pathlib import Path
import unittest
from unittest.mock import MagicMock

from botocore.exceptions import ClientError

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from aws_services import AWSServiceFactory, format_inr
from banking_logic import (
    AccountNotFoundError,
    AuthenticationError,
    BankingError,
    BankingService,
    DuplicateAccountError,
    InsufficientFundsError,
    ValidationError,
)
from config import Config


def _client_error(code: str, message: str = "Mock error") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message}}, "MockOperation")


class InMemoryTable:
    """Lightweight in-memory DynamoDB Table simulator supporting ConditionExpressions."""

    def __init__(self, key_fields: tuple[str, ...]) -> None:
        self.key_fields = key_fields
        self.items: dict[tuple[str, ...], dict] = {}
        self.fail_put_once = False

    def _key_tuple(self, key_dict: dict) -> tuple[str, ...]:
        return tuple(str(key_dict[k]) for k in self.key_fields)

    def get_item(self, Key: dict, **kwargs) -> dict:
        item = self.items.get(self._key_tuple(Key))
        return {"Item": dict(item)} if item is not None else {}

    def put_item(self, Item: dict, ConditionExpression: str | None = None, **kwargs) -> dict:
        if self.fail_put_once:
            self.fail_put_once = False
            raise _client_error("ProvisionedThroughputExceededException", "Simulated write failure")

        key = self._key_tuple(Item)
        if ConditionExpression and "attribute_not_exists" in ConditionExpression:
            if key in self.items:
                raise _client_error("ConditionalCheckFailedException", "Item already exists")
        self.items[key] = dict(Item)
        return {"ResponseMetadata": {"HTTPStatusCode": 200}}

    def delete_item(self, Key: dict, **kwargs) -> dict:
        self.items.pop(self._key_tuple(Key), None)
        return {"ResponseMetadata": {"HTTPStatusCode": 200}}

    def update_item(
        self,
        Key: dict,
        UpdateExpression: str,
        ConditionExpression: str | None = None,
        ExpressionAttributeNames: dict | None = None,
        ExpressionAttributeValues: dict | None = None,
        **kwargs,
    ) -> dict:
        key = self._key_tuple(Key)
        item = self.items.get(key)
        vals = ExpressionAttributeValues or {}

        if ConditionExpression:
            if "attribute_exists(account_id)" in ConditionExpression and item is None:
                raise _client_error("ConditionalCheckFailedException", "Missing account")
            if "#status = :active" in ConditionExpression and (
                item is None or item.get("status") != vals.get(":active")
            ):
                raise _client_error("ConditionalCheckFailedException", "Account inactive")
            if "balance >= :amt" in ConditionExpression:
                if Decimal(str(item["balance"])) < Decimal(str(vals[":amt"])):
                    raise _client_error("ConditionalCheckFailedException", "Insufficient funds")

        assert item is not None
        amt = Decimal(str(vals[":amt"]))
        if "balance + :amt" in UpdateExpression:
            item["balance"] = Decimal(str(item["balance"])) + amt
        elif "balance - :amt" in UpdateExpression:
            item["balance"] = Decimal(str(item["balance"])) - amt

        return {"Attributes": dict(item)}

    def query(
        self,
        IndexName: str | None = None,
        KeyConditionExpression=None,
        ScanIndexForward: bool = True,
        Limit: int | None = None,
        **kwargs,
    ) -> dict:
        # Inspect boto3 ConditionExpression tree cleanly
        expr_dict = KeyConditionExpression.get_expression()
        operator = expr_dict["operator"]

        if IndexName == "email-index":
            target_email = expr_dict["values"][1]
            matches = [dict(i) for i in self.items.values() if i.get("email") == target_email]
        elif operator == "AND":
            left, right = expr_dict["values"]
            acc_id = left.get_expression()["values"][1]
            since_ts = right.get_expression()["values"][1]
            matches = [
                dict(i)
                for i in self.items.values()
                if i.get("account_id") == acc_id and i.get("timestamp", "") >= since_ts
            ]
        else:
            acc_id = expr_dict["values"][1]
            matches = [dict(i) for i in self.items.values() if i.get("account_id") == acc_id]

        matches.sort(key=lambda x: str(x.get("timestamp", "")), reverse=not ScanIndexForward)
        if Limit is not None:
            matches = matches[:Limit]
        return {"Items": matches}

    def scan(self, **kwargs) -> dict:
        return {"Items": [dict(i) for i in self.items.values()]}


class MockAWSFactory(AWSServiceFactory):
    """Test double providing in-memory DynamoDB tables and mocked SNS client."""

    def __init__(self, sns_topic_arn: str = "") -> None:
        class TestConfig(Config):
            SNS_TOPIC_ARN = sns_topic_arn

        super().__init__(app_config=TestConfig)
        self._users = InMemoryTable(("account_id",))
        self._transactions = InMemoryTable(("account_id", "timestamp"))
        self._mock_sns = MagicMock()
        self._mock_sns.publish.return_value = {"MessageId": "mock-sns-msg-001"}

    @property
    def users_table(self):
        return self._users

    @property
    def transactions_table(self):
        return self._transactions

    @property
    def sns(self):
        return self._mock_sns


class CloudBankTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.aws = MockAWSFactory(
            sns_topic_arn="arn:aws:sns:ap-south-1:123456789012:CloudBankComplianceAlerts"
        )
        self.service = BankingService(aws_services=self.aws, app_config=self.aws.config)
        self.app = create_app(
            test_config={"TESTING": True, "SECRET_KEY": "test-secret-key"},
            banking_service=self.service,
        )
        self.client = self.app.test_client()

    def _get_csrf(self, html: str) -> str:
        match = re.search(r'name="_csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(match, "CSRF token should be rendered in form")
        return match.group(1)

    def test_format_inr_indian_grouping(self) -> None:
        self.assertEqual(format_inr(Decimal("0")), "₹0.00")
        self.assertEqual(format_inr(Decimal("999.5")), "₹999.50")
        self.assertEqual(format_inr(Decimal("125000")), "₹1,25,000.00")
        self.assertEqual(format_inr(Decimal("12345678.90")), "₹1,23,45,678.90")
        self.assertEqual(format_inr(Decimal("-50000.25")), "-₹50,000.25")

    def test_registration_login_and_10_digit_account_id(self) -> None:
        user = self.service.register_user("Aarav Sharma", "aarav@example.in", "StrongPass123!")
        self.assertRegex(user["account_id"], r"^1000\d{6}$")
        self.assertEqual(user["balance"], Decimal("0.00"))
        self.assertEqual(user["currency"], "INR")
        self.assertNotIn("password_hash", user)

        with self.assertRaises(DuplicateAccountError):
            self.service.register_user("Aarav Dup", "aarav@example.in", "StrongPass123!")

        authed = self.service.authenticate_user(user["account_id"], "StrongPass123!")
        self.assertEqual(authed["email"], "aarav@example.in")

        with self.assertRaises(AuthenticationError):
            self.service.authenticate_user("aarav@example.in", "WrongPassword")

    def test_deposit_withdraw_overdraft_and_transfer(self) -> None:
        alice = self.service.register_user("Alice Verma", "alice@example.in", "Password123!")
        bob = self.service.register_user("Bob Iyer", "bob@example.in", "Password123!")

        dep = self.service.deposit(alice["account_id"], "15000.50", "Initial deposit")
        self.assertEqual(dep["balance"], Decimal("15000.50"))
        self.assertFalse(dep["transaction"]["flagged"])

        with self.assertRaises(InsufficientFundsError):
            self.service.withdraw(alice["account_id"], "20000.00", "Overdraft attempt")

        wd = self.service.withdraw(alice["account_id"], "2500.25", "ATM cash")
        self.assertEqual(wd["balance"], Decimal("12500.25"))

        tr = self.service.transfer(alice["account_id"], bob["account_id"], "5000.00", "Rent share")
        self.assertEqual(tr["balance"], Decimal("7500.25"))
        self.assertEqual(self.service.get_user(bob["account_id"])["balance"], Decimal("5000.00"))

        alice_txs = self.service.get_account_transactions(alice["account_id"])
        bob_txs = self.service.get_account_transactions(bob["account_id"])
        self.assertEqual(len(alice_txs), 3)
        self.assertEqual(len(bob_txs), 1)
        self.assertEqual(bob_txs[0]["type"], "TRANSFER_IN")

        with self.assertRaises(ValidationError):
            self.service.transfer(alice["account_id"], alice["account_id"], "100", "Self")

        with self.assertRaises(AccountNotFoundError):
            self.service.transfer(alice["account_id"], "1000999999", "100", "Ghost")

    def test_transfer_rollback_on_ledger_write_failure(self) -> None:
        sender = self.service.register_user("Sender Rao", "sender@example.in", "Password123!")
        recv = self.service.register_user("Receiver Nair", "recv@example.in", "Password123!")
        self.service.deposit(sender["account_id"], "10000.00")

        self.aws.transactions_table.fail_put_once = True
        with self.assertRaises(BankingError):
            self.service.transfer(sender["account_id"], recv["account_id"], "4000.00")

        self.assertEqual(self.service.get_user(sender["account_id"])["balance"], Decimal("10000.00"))
        self.assertEqual(self.service.get_user(recv["account_id"])["balance"], Decimal("0.00"))

    def test_suspicious_threshold_and_velocity_sns_alerts(self) -> None:
        u = self.service.register_user("Meera Patel", "meera@example.in", "Password123!")
        res = self.service.deposit(u["account_id"], "50000.00", "High value deposit")
        self.assertTrue(res["transaction"]["flagged"])
        self.assertIn("₹50,000.00", res["transaction"]["flag_reason"])
        self.assertTrue(res["alert"]["sent"])
        self.aws.sns.publish.assert_called_once()
        publish_kwargs = self.aws.sns.publish.call_args.kwargs
        self.assertIn("₹50,000.00", publish_kwargs["Message"])

        # Rapid velocity check (3rd tx within 5 minutes triggers flag even below ₹50,000)
        self.service.deposit(u["account_id"], "1000.00", "Tx 2")
        res3 = self.service.deposit(u["account_id"], "1000.00", "Tx 3")
        self.assertTrue(res3["transaction"]["flagged"])
        self.assertIn("High-frequency activity", res3["transaction"]["flag_reason"])

        # Missing SNS topic ARN must degrade gracefully without crashing
        aws_no_sns = MockAWSFactory(sns_topic_arn="")
        svc_no_sns = BankingService(aws_services=aws_no_sns, app_config=aws_no_sns.config)
        u2 = svc_no_sns.register_user("Dev User", "dev@example.in", "Password123!")
        res_no_sns = svc_no_sns.deposit(u2["account_id"], "60000.00", "Local test")
        self.assertTrue(res_no_sns["transaction"]["flagged"])
        self.assertFalse(res_no_sns["alert"]["sent"])

    def test_flask_rbac_routes_and_csv_exports(self) -> None:
        # Register customer via web UI
        reg_page = self.client.get("/register").get_data(as_text=True)
        csrf = self._get_csrf(reg_page)
        resp = self.client.post(
            "/register",
            data={
                "_csrf_token": csrf,
                "full_name": "Kiran Kulkarni",
                "email": "kiran@example.in",
                "password": "Password123!",
                "confirm_password": "Password123!",
                "role": "customer",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Kiran Kulkarni", resp.get_data(as_text=True))

        # Customer cannot access analyst dashboard
        forbidden = self.client.get("/analytics")
        self.assertEqual(forbidden.status_code, 403)

        # Deposit via customer dashboard form
        dash_html = self.client.get("/dashboard").get_data(as_text=True)
        csrf = self._get_csrf(dash_html)
        dep_resp = self.client.post(
            "/deposit",
            data={"_csrf_token": csrf, "amount": "75000.00", "description": "Bonus"},
            follow_redirects=True,
        )
        dep_text = dep_resp.get_data(as_text=True)
        self.assertIn("₹75,000.00", dep_text)

        # Export personal CSV
        csv_resp = self.client.get("/history/export")
        self.assertEqual(csv_resp.status_code, 200)
        csv_text = csv_resp.data.decode("utf-8-sig")
        self.assertIn("₹75,000.00", csv_text)
        self.assertIn("YES", csv_text)

        # Logout and register analyst
        self.client.post("/logout", data={"_csrf_token": csrf})
        reg_page = self.client.get("/register").get_data(as_text=True)
        csrf = self._get_csrf(reg_page)
        analyst_resp = self.client.post(
            "/register",
            data={
                "_csrf_token": csrf,
                "full_name": "Priya Analyst",
                "email": "priya.analyst@example.in",
                "password": "Password123!",
                "confirm_password": "Password123!",
                "role": "analyst",
            },
            follow_redirects=True,
        )
        self.assertEqual(analyst_resp.status_code, 200)
        analytics_html = analyst_resp.get_data(as_text=True)
        self.assertIn("System-Wide INR Analytics", analytics_html)
        self.assertIn("₹75,000.00", analytics_html)

        # Analyst CSV compliance export
        report_resp = self.client.get("/analytics/export?flagged=true")
        self.assertEqual(report_resp.status_code, 200)
        report_text = report_resp.data.decode("utf-8-sig")
        self.assertIn("Account ID", report_text)
        self.assertIn("₹75,000.00", report_text)

    def test_all_ui_routes_transfer_withdraw_history_health_and_errors(self) -> None:
        # Health and static assets
        health_resp = self.client.get("/health")
        self.assertEqual(health_resp.status_code, 200)
        self.assertEqual(health_resp.get_json()["currency"], "INR")
        with self.client.get("/static/css/style.css") as css_resp:
            self.assertEqual(css_resp.status_code, 200)
        with self.client.get("/static/js/main.js") as js_resp:
            self.assertEqual(js_resp.status_code, 200)
        self.assertEqual(self.client.get("/does-not-exist").status_code, 404)

        # Seed two users
        sender = self.service.register_user("Rohan Mehta", "rohan@example.in", "Password123!")
        recipient = self.service.register_user("Sneha Rao", "sneha@example.in", "Password123!")

        # Login via POST /login
        login_html = self.client.get("/login").get_data(as_text=True)
        csrf = self._get_csrf(login_html)
        login_resp = self.client.post(
            "/login",
            data={"_csrf_token": csrf, "identifier": "rohan@example.in", "password": "Password123!"},
            follow_redirects=True,
        )
        self.assertEqual(login_resp.status_code, 200)
        login_dash_html = login_resp.get_data(as_text=True)
        self.assertIn(sender["account_id"], login_dash_html)
        csrf = self._get_csrf(login_dash_html)

        # Deposit, Withdraw, Transfer via UI routes
        self.client.post(
            "/deposit",
            data={"_csrf_token": csrf, "amount": "20000.00", "description": "Salary"},
            follow_redirects=True,
        )
        wd_resp = self.client.post(
            "/withdraw",
            data={"_csrf_token": csrf, "amount": "1500.00", "description": "ATM"},
            follow_redirects=True,
        )
        self.assertIn("₹18,500.00", wd_resp.get_data(as_text=True))

        transfer_get = self.client.get("/transfer")
        self.assertEqual(transfer_get.status_code, 200)
        tr_resp = self.client.post(
            "/transfer",
            data={
                "_csrf_token": csrf,
                "recipient_account_id": recipient["account_id"],
                "amount": "3500.00",
                "description": "Rent payment",
            },
            follow_redirects=True,
        )
        self.assertEqual(tr_resp.status_code, 200)
        self.assertIn("₹15,000.00", tr_resp.get_data(as_text=True))

        # Filter history page
        hist_resp = self.client.get("/history?type=TRANSFER_OUT&q=Rent")
        self.assertEqual(hist_resp.status_code, 200)
        hist_text = hist_resp.get_data(as_text=True)
        self.assertIn("Rent payment", hist_text)
        self.assertIn("₹3,500.00", hist_text)

    def test_dynamic_json_apis_and_rbac(self) -> None:
        # Unauthenticated API requests return JSON 401
        unauth = self.client.get("/api/account/summary")
        self.assertEqual(unauth.status_code, 401)
        self.assertIn("error", unauth.get_json())

        alice = self.service.register_user("Alice Dynamic", "alicedyn@example.in", "Password123!")
        bob = self.service.register_user("Bob Dynamic", "bobdyn@example.in", "Password123!")
        analyst = self.service.register_user("Analyst Dyn", "analystdyn@example.in", "Password123!", role="analyst")

        # Sign in as Alice
        login_html = self.client.get("/login").get_data(as_text=True)
        csrf = self._get_csrf(login_html)
        dash_html = self.client.post(
            "/login",
            data={"_csrf_token": csrf, "identifier": alice["account_id"], "password": "Password123!"},
            follow_redirects=True,
        ).get_data(as_text=True)
        csrf = self._get_csrf(dash_html)

        # Lookup Bob & self
        lookup_bob = self.client.get(f"/api/account/lookup/{bob['account_id']}")
        self.assertEqual(lookup_bob.status_code, 200)
        self.assertTrue(lookup_bob.get_json()["found"])
        self.assertEqual(lookup_bob.get_json()["full_name"], "Bob Dynamic")
        self.assertFalse(lookup_bob.get_json()["is_self"])

        lookup_self = self.client.get(f"/api/account/lookup/{alice['account_id']}")
        self.assertTrue(lookup_self.get_json()["is_self"])

        # Async deposit, withdraw, transfer via JSON APIs with X-CSRF-Token
        dep_api = self.client.post(
            "/api/deposit",
            json={"amount": "60000.00", "description": "API Bonus"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(dep_api.status_code, 200)
        self.assertEqual(dep_api.get_json()["balance_formatted"], "₹60,000.00")
        self.assertTrue(dep_api.get_json()["transaction"]["flagged"])

        wd_api = self.client.post(
            "/api/withdraw",
            json={"amount": "10000.00", "description": "API ATM"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(wd_api.status_code, 200)
        self.assertEqual(wd_api.get_json()["balance_formatted"], "₹50,000.00")

        tr_api = self.client.post(
            "/api/transfer",
            json={"recipient_account_id": bob["account_id"], "amount": "15000.00", "description": "API Rent"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(tr_api.status_code, 200)
        self.assertEqual(tr_api.get_json()["balance_formatted"], "₹35,000.00")

        # Live summary & history APIs
        summary = self.client.get("/api/account/summary").get_json()
        self.assertEqual(summary["balance_formatted"], "₹35,000.00")
        self.assertEqual(len(summary["recent_transactions"]), 3)

        hist_api = self.client.get("/api/history?type=TRANSFER_OUT&q=Rent").get_json()
        self.assertEqual(hist_api["count"], 1)
        self.assertEqual(hist_api["transactions"][0]["amount_formatted"], "₹15,000.00")

        # Customer blocked from /api/analytics with JSON 403
        self.assertEqual(self.client.get("/api/analytics").status_code, 403)

        # Sign in as Analyst and verify /api/analytics
        self.client.post("/logout", data={"_csrf_token": csrf})
        login_html = self.client.get("/login").get_data(as_text=True)
        csrf = self._get_csrf(login_html)
        self.client.post(
            "/login",
            data={"_csrf_token": csrf, "identifier": analyst["email"], "password": "Password123!"},
            follow_redirects=True,
        )
        analytics_api = self.client.get("/api/analytics?flagged=true")
        self.assertEqual(analytics_api.status_code, 200)
        payload = analytics_api.get_json()
        self.assertEqual(payload["kpis"]["total_deposits_formatted"], "₹60,000.00")
        self.assertGreaterEqual(payload["count"], 1)


if __name__ == "__main__":
    unittest.main()

"""Flask web application entry point for CloudBank Analytics (INR)."""

from __future__ import annotations

import csv
from functools import wraps
import io
import logging
import secrets
from typing import Any, Callable

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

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

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


def create_app(
    test_config: dict[str, Any] | None = None,
    banking_service: BankingService | None = None,
) -> Flask:
    """Create and configure the CloudBank Analytics Flask application."""
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    if app.config.get("FLASK_ENV") == "production" and app.config.get("SECRET_KEY", "").startswith(
        "dev-only-"
    ):
        logger.warning(
            "Using default SECRET_KEY in production mode. Set SECRET_KEY in environment variables."
        )

    service = banking_service or BankingService(
        aws_services=AWSServiceFactory(app_config=Config),
        app_config=Config,
    )
    app.extensions["banking_service"] = service

    # ------------------------------------------------------------------
    # Template Filters & Context Processors
    # ------------------------------------------------------------------

    @app.template_filter("format_inr")
    def format_inr_filter(value: Any) -> str:
        """Format numbers as Indian Rupees (₹1,25,000.00)."""
        return format_inr(value)

    def _format_utc(ts: str) -> str:
        """Format ISO-8601 UTC timestamps cleanly for UI display."""
        if not ts:
            return "-"
        return ts.replace("T", " ").replace("Z", " UTC")[:23]

    @app.template_filter("format_utc")
    def format_utc_filter(ts: str) -> str:
        """Jinja2 filter wrapper for UTC timestamp display."""
        return _format_utc(ts)

    def _serialize_transaction(tx: dict[str, Any]) -> dict[str, Any]:
        """Convert a transaction record into a JSON-safe dictionary with INR formatting."""
        amount = tx.get("amount", "0.00")
        tx_type = tx.get("type", "")
        is_credit = tx_type in {"DEPOSIT", "TRANSFER_IN"}
        return {
            "account_id": tx.get("account_id", ""),
            "timestamp": tx.get("timestamp", ""),
            "timestamp_formatted": _format_utc(str(tx.get("timestamp", ""))),
            "transaction_id": tx.get("transaction_id", ""),
            "type": tx_type,
            "is_credit": is_credit,
            "amount": str(amount),
            "amount_formatted": format_inr(amount),
            "counterparty_account_id": tx.get("counterparty_account_id") or "SELF",
            "description": tx.get("description") or "-",
            "flagged": bool(tx.get("flagged", False)),
            "flag_reason": tx.get("flag_reason", ""),
        }

    def _serialize_kpis(kpis: dict[str, Any]) -> dict[str, Any]:
        """Convert system KPI Decimals into formatted INR strings for live updates."""
        return {
            "total_deposits": str(kpis["total_deposits"]),
            "total_deposits_formatted": format_inr(kpis["total_deposits"]),
            "total_withdrawals": str(kpis["total_withdrawals"]),
            "total_withdrawals_formatted": format_inr(kpis["total_withdrawals"]),
            "total_transfer_volume": str(kpis["total_transfer_volume"]),
            "total_transfer_volume_formatted": format_inr(kpis["total_transfer_volume"]),
            "total_volume": str(kpis["total_volume"]),
            "total_volume_formatted": format_inr(kpis["total_volume"]),
            "total_system_balance": str(kpis["total_system_balance"]),
            "total_system_balance_formatted": format_inr(kpis["total_system_balance"]),
            "flagged_count": kpis["flagged_count"],
            "total_tx_count": kpis["total_tx_count"],
            "active_accounts_count": kpis["active_accounts_count"],
        }

    def _extract_filter_params() -> dict[str, str]:
        """Read standard transaction query filter parameters from the current request."""
        return {
            "type": request.args.get("type", ""),
            "flagged": request.args.get("flagged", ""),
            "q": request.args.get("q", ""),
            "start_date": request.args.get("start_date", ""),
            "end_date": request.args.get("end_date", ""),
        }

    def _extract_payload() -> dict[str, Any]:
        """Extract request data from JSON body or HTML form submission."""
        json_body = request.get_json(silent=True)
        if isinstance(json_body, dict):
            return json_body
        return request.form

    def _is_api_request() -> bool:
        return request.path.startswith("/api/")

    def generate_csrf_token() -> str:
        """Generate or return the per-session CSRF token."""
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_hex(32)
        return session["_csrf_token"]

    app.jinja_env.globals["csrf_token"] = generate_csrf_token

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "current_user": getattr(g, "user", None),
            "suspicious_threshold": Config.SUSPICIOUS_THRESHOLD_INR,
            "aws_region": Config.AWS_REGION,
        }

    # ------------------------------------------------------------------
    # Request Lifecycle & CSRF Guard
    # ------------------------------------------------------------------

    @app.before_request
    def load_session_user_and_csrf() -> None:
        g.user = None
        if "account_id" in session:
            g.user = {
                "account_id": session.get("account_id"),
                "full_name": session.get("full_name"),
                "email": session.get("email"),
                "role": session.get("role"),
            }

        if app.config.get("CSRF_ENABLED", True) and request.method in {"POST", "PUT", "DELETE"}:
            token = session.get("_csrf_token")
            submitted = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token")
            if not token or not submitted or not secrets.compare_digest(token, submitted):
                abort(403, description="Invalid or missing CSRF security token.")

    # ------------------------------------------------------------------
    # Auth & Role Decorators
    # ------------------------------------------------------------------

    def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if not session.get("account_id"):
                if _is_api_request():
                    return jsonify({"error": "Authentication required."}), 401
                flash("Please sign in to access your CloudBank account.", "warning")
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    def role_required(required_role: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
            @wraps(view)
            def wrapped(*args: Any, **kwargs: Any) -> Any:
                if not session.get("account_id"):
                    if _is_api_request():
                        return jsonify({"error": "Authentication required."}), 401
                    flash("Please sign in to continue.", "warning")
                    return redirect(url_for("login"))
                if session.get("role") != required_role:
                    if _is_api_request():
                        return jsonify({"error": "You do not have permission to access this resource."}), 403
                    abort(403, description="You do not have permission to access this resource.")
                return view(*args, **kwargs)

            return wrapped

        return decorator

    # ------------------------------------------------------------------
    # Routes: Public & Authentication
    # ------------------------------------------------------------------

    @app.route("/health")
    def health() -> Response:
        """Health check endpoint for load balancers and systemd monitoring."""
        return jsonify({"status": "ok", "service": "cloudbank-analytics", "currency": "INR"})

    @app.route("/")
    def index() -> Any:
        if session.get("account_id"):
            if session.get("role") == "analyst":
                return redirect(url_for("analytics"))
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register() -> Any:
        if session.get("account_id"):
            return redirect(url_for("index"))

        if request.method == "POST":
            full_name = request.form.get("full_name", "")
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")
            role = request.form.get("role", "customer")
            analyst_code = request.form.get("analyst_code", "")

            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("register.html", form_data=request.form), 400

            try:
                user = service.register_user(
                    full_name=full_name,
                    email=email,
                    password=password,
                    role=role,
                    analyst_code=analyst_code,
                )
            except (ValidationError, DuplicateAccountError) as exc:
                flash(str(exc), "danger")
                return render_template("register.html", form_data=request.form), 400
            except BankingError as exc:
                flash(str(exc), "danger")
                return render_template("register.html", form_data=request.form), 500

            session.clear()
            session.permanent = True
            session["account_id"] = user["account_id"]
            session["full_name"] = user["full_name"]
            session["email"] = user["email"]
            session["role"] = user["role"]

            flash(
                f"Account created successfully! Your 10-digit INR Account Number is {user['account_id']}.",
                "success",
            )
            if user["role"] == "analyst":
                return redirect(url_for("analytics"))
            return redirect(url_for("dashboard"))

        return render_template("register.html", form_data={})

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        if session.get("account_id"):
            return redirect(url_for("index"))

        if request.method == "POST":
            identifier = request.form.get("identifier", "")
            password = request.form.get("password", "")

            try:
                user = service.authenticate_user(identifier=identifier, password=password)
            except (ValidationError, AuthenticationError) as exc:
                flash(str(exc), "danger")
                return render_template("login.html", identifier=identifier), 401
            except BankingError as exc:
                flash(str(exc), "danger")
                return render_template("login.html", identifier=identifier), 500

            session.clear()
            session.permanent = True
            session["account_id"] = user["account_id"]
            session["full_name"] = user["full_name"]
            session["email"] = user["email"]
            session["role"] = user["role"]

            flash(f"Welcome back, {user['full_name']}.", "success")
            if user["role"] == "analyst":
                return redirect(url_for("analytics"))
            return redirect(url_for("dashboard"))

        return render_template("login.html", identifier="")

    @app.route("/logout", methods=["POST"])
    def logout() -> Any:
        session.clear()
        flash("You have been securely logged out.", "info")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # Routes: Customer Banking Operations
    # ------------------------------------------------------------------

    @app.route("/dashboard")
    @login_required
    def dashboard() -> Any:
        account_id = session["account_id"]
        try:
            user = service.get_user(account_id)
            recent_transactions = service.get_account_transactions(account_id)[:8]
        except BankingError as exc:
            flash(str(exc), "danger")
            user = {
                "account_id": account_id,
                "full_name": session.get("full_name", "Customer"),
                "email": session.get("email", ""),
                "role": session.get("role", "customer"),
                "balance": 0,
                "currency": "INR",
                "status": "ACTIVE",
            }
            recent_transactions = []

        return render_template(
            "dashboard.html",
            user=user,
            recent_transactions=recent_transactions,
        )

    @app.route("/deposit", methods=["POST"])
    @login_required
    def deposit() -> Any:
        account_id = session["account_id"]
        amount = request.form.get("amount", "")
        description = request.form.get("description", "")

        try:
            result = service.deposit(account_id, amount, description)
            tx = result["transaction"]
            msg = f"Deposited {format_inr(tx['amount'])} successfully. New balance: {format_inr(result['balance'])}."
            if tx.get("flagged"):
                flash(
                    f"{msg} Compliance notice: transaction flagged for review ({tx['flag_reason']}).",
                    "warning",
                )
            else:
                flash(msg, "success")
        except (ValidationError, AccountNotFoundError, BankingError) as exc:
            flash(str(exc), "danger")

        return redirect(url_for("dashboard"))

    @app.route("/withdraw", methods=["POST"])
    @login_required
    def withdraw() -> Any:
        account_id = session["account_id"]
        amount = request.form.get("amount", "")
        description = request.form.get("description", "")

        try:
            result = service.withdraw(account_id, amount, description)
            tx = result["transaction"]
            msg = f"Withdrew {format_inr(tx['amount'])} successfully. Remaining balance: {format_inr(result['balance'])}."
            if tx.get("flagged"):
                flash(
                    f"{msg} Compliance notice: transaction flagged for review ({tx['flag_reason']}).",
                    "warning",
                )
            else:
                flash(msg, "success")
        except (ValidationError, InsufficientFundsError, AccountNotFoundError, BankingError) as exc:
            flash(str(exc), "danger")

        return redirect(url_for("dashboard"))

    @app.route("/transfer", methods=["GET", "POST"])
    @login_required
    def transfer() -> Any:
        account_id = session["account_id"]
        try:
            user = service.get_user(account_id)
        except BankingError as exc:
            flash(str(exc), "danger")
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            recipient_id = request.form.get("recipient_account_id", "")
            amount = request.form.get("amount", "")
            description = request.form.get("description", "")

            try:
                result = service.transfer(
                    sender_account_id=account_id,
                    recipient_account_id=recipient_id,
                    raw_amount=amount,
                    description=description,
                )
                tx = result["transaction"]
                msg = (
                    f"Transferred {format_inr(tx['amount'])} to {result['recipient_name']} "
                    f"({recipient_id.strip()}). Updated balance: {format_inr(result['balance'])}."
                )
                if tx.get("flagged"):
                    flash(
                        f"{msg} Compliance notice: transaction flagged for review ({tx['flag_reason']}).",
                        "warning",
                    )
                else:
                    flash(msg, "success")
                return redirect(url_for("transfer"))
            except (
                ValidationError,
                InsufficientFundsError,
                AccountNotFoundError,
                BankingError,
            ) as exc:
                flash(str(exc), "danger")
                return render_template("transfer.html", user=user, form_data=request.form), 400

        return render_template("transfer.html", user=user, form_data={})

    @app.route("/history")
    @login_required
    def history() -> Any:
        account_id = session["account_id"]
        tx_type = request.args.get("type", "")
        flagged_param = request.args.get("flagged", "")
        search_query = request.args.get("q", "")
        start_date = request.args.get("start_date", "")
        end_date = request.args.get("end_date", "")

        try:
            user = service.get_user(account_id)
            transactions = service.get_account_transactions(
                account_id=account_id,
                tx_type=tx_type,
                flagged_only=(flagged_param == "true"),
                search_query=search_query,
                start_date=start_date,
                end_date=end_date,
            )
        except BankingError as exc:
            flash(str(exc), "danger")
            user = {"account_id": account_id, "balance": 0, "full_name": session.get("full_name")}
            transactions = []

        return render_template(
            "history.html",
            user=user,
            transactions=transactions,
            filters={
                "type": tx_type,
                "flagged": flagged_param,
                "q": search_query,
                "start_date": start_date,
                "end_date": end_date,
            },
        )

    @app.route("/history/export")
    @login_required
    def export_history_csv() -> Response:
        account_id = session["account_id"]
        tx_type = request.args.get("type", "")
        flagged_param = request.args.get("flagged", "")
        search_query = request.args.get("q", "")
        start_date = request.args.get("start_date", "")
        end_date = request.args.get("end_date", "")

        transactions = service.get_account_transactions(
            account_id=account_id,
            tx_type=tx_type,
            flagged_only=(flagged_param == "true"),
            search_query=search_query,
            start_date=start_date,
            end_date=end_date,
        )

        return _build_csv_response(
            transactions,
            filename=f"cloudbank_statement_{account_id}.csv",
            include_account_col=False,
        )

    # ------------------------------------------------------------------
    # Routes: Analyst Compliance & Reporting Dashboard
    # ------------------------------------------------------------------

    @app.route("/analytics")
    @login_required
    @role_required("analyst")
    def analytics() -> Any:
        tx_type = request.args.get("type", "")
        flagged_param = request.args.get("flagged", "")
        search_query = request.args.get("q", "")
        start_date = request.args.get("start_date", "")
        end_date = request.args.get("end_date", "")

        try:
            data = service.get_system_analytics(
                tx_type=tx_type,
                flagged_only=(flagged_param == "true"),
                search_query=search_query,
                start_date=start_date,
                end_date=end_date,
            )
        except BankingError as exc:
            flash(str(exc), "danger")
            data = {
                "kpis": {
                    "total_deposits": 0,
                    "total_withdrawals": 0,
                    "total_transfer_volume": 0,
                    "total_volume": 0,
                    "flagged_count": 0,
                    "total_tx_count": 0,
                    "active_accounts_count": 0,
                    "total_system_balance": 0,
                },
                "chart_data": {
                    "volume_by_type": {"labels": [], "values": []},
                    "daily_trend": {"labels": [], "deposits": [], "withdrawals": [], "transfers": []},
                },
                "transactions": [],
            }

        return render_template(
            "analytics.html",
            kpis=data["kpis"],
            chart_data=data["chart_data"],
            transactions=data["transactions"],
            filters={
                "type": tx_type,
                "flagged": flagged_param,
                "q": search_query,
                "start_date": start_date,
                "end_date": end_date,
            },
        )

    @app.route("/analytics/export")
    @login_required
    @role_required("analyst")
    def export_analytics_csv() -> Response:
        tx_type = request.args.get("type", "")
        flagged_param = request.args.get("flagged", "")
        search_query = request.args.get("q", "")
        start_date = request.args.get("start_date", "")
        end_date = request.args.get("end_date", "")

        data = service.get_system_analytics(
            tx_type=tx_type,
            flagged_only=(flagged_param == "true"),
            search_query=search_query,
            start_date=start_date,
            end_date=end_date,
        )

        return _build_csv_response(
            data["transactions"],
            filename="cloudbank_compliance_report.csv",
            include_account_col=True,
        )

    # ------------------------------------------------------------------
    # Dynamic JSON APIs (Live Dashboard, Transfers, History & Analytics)
    # ------------------------------------------------------------------

    @app.route("/api/account/summary")
    @login_required
    def api_account_summary() -> Any:
        """Return live INR balance and recent transactions for the active user."""
        account_id = session["account_id"]
        try:
            user = service.get_user(account_id)
            txs = service.get_account_transactions(account_id)[:8]
        except BankingError as exc:
            return jsonify({"error": str(exc)}), 500

        return jsonify(
            {
                "account_id": user["account_id"],
                "full_name": user["full_name"],
                "status": user["status"],
                "balance": str(user["balance"]),
                "balance_formatted": format_inr(user["balance"]),
                "recent_transactions": [_serialize_transaction(tx) for tx in txs],
            }
        )

    @app.route("/api/account/lookup/<account_id>")
    @login_required
    def api_account_lookup(account_id: str) -> Any:
        """Verify recipient account ID availability and display name dynamically."""
        try:
            recipient = service.get_user(account_id)
        except ValidationError as exc:
            return jsonify({"found": False, "error": str(exc)}), 400
        except AccountNotFoundError:
            return jsonify({"found": False, "error": "Account not found."}), 404
        except BankingError as exc:
            return jsonify({"found": False, "error": str(exc)}), 500

        is_self = recipient["account_id"] == session["account_id"]
        is_active = recipient.get("status") == "ACTIVE"
        return jsonify(
            {
                "found": True,
                "account_id": recipient["account_id"],
                "full_name": recipient["full_name"],
                "status": recipient["status"],
                "is_active": is_active,
                "is_self": is_self,
            }
        )

    @app.route("/api/deposit", methods=["POST"])
    @login_required
    def api_deposit() -> Any:
        """Execute an asynchronous INR deposit and return updated ledger state."""
        payload = _extract_payload()
        account_id = session["account_id"]
        try:
            result = service.deposit(
                account_id,
                payload.get("amount", ""),
                str(payload.get("description", "")),
            )
        except (ValidationError, AccountNotFoundError) as exc:
            return jsonify({"error": str(exc)}), 400
        except BankingError as exc:
            return jsonify({"error": str(exc)}), 500

        tx = result["transaction"]
        msg = (
            f"Deposited {format_inr(tx['amount'])} successfully. "
            f"New balance: {format_inr(result['balance'])}."
        )
        category = "success"
        if tx.get("flagged"):
            msg = f"{msg} Compliance notice: transaction flagged ({tx['flag_reason']})."
            category = "warning"

        return jsonify(
            {
                "message": msg,
                "category": category,
                "balance": str(result["balance"]),
                "balance_formatted": format_inr(result["balance"]),
                "transaction": _serialize_transaction(tx),
            }
        )

    @app.route("/api/withdraw", methods=["POST"])
    @login_required
    def api_withdraw() -> Any:
        """Execute an asynchronous INR withdrawal with atomic balance guard."""
        payload = _extract_payload()
        account_id = session["account_id"]
        try:
            result = service.withdraw(
                account_id,
                payload.get("amount", ""),
                str(payload.get("description", "")),
            )
        except (ValidationError, InsufficientFundsError, AccountNotFoundError) as exc:
            return jsonify({"error": str(exc)}), 400
        except BankingError as exc:
            return jsonify({"error": str(exc)}), 500

        tx = result["transaction"]
        msg = (
            f"Withdrew {format_inr(tx['amount'])} successfully. "
            f"Remaining balance: {format_inr(result['balance'])}."
        )
        category = "success"
        if tx.get("flagged"):
            msg = f"{msg} Compliance notice: transaction flagged ({tx['flag_reason']})."
            category = "warning"

        return jsonify(
            {
                "message": msg,
                "category": category,
                "balance": str(result["balance"]),
                "balance_formatted": format_inr(result["balance"]),
                "transaction": _serialize_transaction(tx),
            }
        )

    @app.route("/api/transfer", methods=["POST"])
    @login_required
    def api_transfer() -> Any:
        """Execute an asynchronous account-to-account INR transfer."""
        payload = _extract_payload()
        account_id = session["account_id"]
        recipient_id = str(payload.get("recipient_account_id", ""))
        try:
            result = service.transfer(
                sender_account_id=account_id,
                recipient_account_id=recipient_id,
                raw_amount=payload.get("amount", ""),
                description=str(payload.get("description", "")),
            )
        except (ValidationError, InsufficientFundsError, AccountNotFoundError) as exc:
            return jsonify({"error": str(exc)}), 400
        except BankingError as exc:
            return jsonify({"error": str(exc)}), 500

        tx = result["transaction"]
        msg = (
            f"Transferred {format_inr(tx['amount'])} to {result['recipient_name']} "
            f"({recipient_id.strip()}). Updated balance: {format_inr(result['balance'])}."
        )
        category = "success"
        if tx.get("flagged"):
            msg = f"{msg} Compliance notice: transaction flagged ({tx['flag_reason']})."
            category = "warning"

        return jsonify(
            {
                "message": msg,
                "category": category,
                "balance": str(result["balance"]),
                "balance_formatted": format_inr(result["balance"]),
                "recipient_name": result["recipient_name"],
                "transaction": _serialize_transaction(tx),
            }
        )

    @app.route("/api/history")
    @login_required
    def api_history() -> Any:
        """Return dynamically filtered personal transactions for the active user."""
        account_id = session["account_id"]
        filters = _extract_filter_params()
        try:
            user = service.get_user(account_id)
            txs = service.get_account_transactions(
                account_id=account_id,
                tx_type=filters["type"],
                flagged_only=(filters["flagged"] == "true"),
                search_query=filters["q"],
                start_date=filters["start_date"],
                end_date=filters["end_date"],
            )
        except BankingError as exc:
            return jsonify({"error": str(exc)}), 500

        return jsonify(
            {
                "balance": str(user["balance"]),
                "balance_formatted": format_inr(user["balance"]),
                "count": len(txs),
                "transactions": [_serialize_transaction(tx) for tx in txs],
            }
        )

    @app.route("/api/analytics")
    @login_required
    @role_required("analyst")
    def api_analytics() -> Any:
        """Return live system-wide INR KPIs, Chart.js datasets, and filtered ledger."""
        filters = _extract_filter_params()
        try:
            data = service.get_system_analytics(
                tx_type=filters["type"],
                flagged_only=(filters["flagged"] == "true"),
                search_query=filters["q"],
                start_date=filters["start_date"],
                end_date=filters["end_date"],
            )
        except BankingError as exc:
            return jsonify({"error": str(exc)}), 500

        return jsonify(
            {
                "kpis": _serialize_kpis(data["kpis"]),
                "chart_data": data["chart_data"],
                "count": len(data["transactions"]),
                "transactions": [_serialize_transaction(tx) for tx in data["transactions"]],
            }
        )

    # ------------------------------------------------------------------
    # Error Handlers
    # ------------------------------------------------------------------

    @app.errorhandler(403)
    def forbidden(error: Any) -> Any:
        msg = getattr(error, "description", "You are not authorized to view this page.")
        if _is_api_request():
            return jsonify({"error": msg}), 403
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Forbidden",
                message=msg,
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(error: Any) -> Any:
        if _is_api_request():
            return jsonify({"error": "Requested API endpoint not found."}), 404
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found",
                message="The requested CloudBank page could not be found.",
            ),
            404,
        )

    @app.errorhandler(500)
    def internal_error(error: Any) -> Any:
        if _is_api_request():
            return jsonify({"error": "An unexpected server error occurred."}), 500
        return (
            render_template(
                "error.html",
                code=500,
                title="Internal Server Error",
                message="An unexpected error occurred. Please try again shortly.",
            ),
            500,
        )

    return app


def _build_csv_response(
    transactions: list[dict[str, Any]],
    filename: str,
    include_account_col: bool,
) -> Response:
    """Build a UTF-8 BOM CSV response with properly formatted INR columns."""
    output = io.StringIO()
    writer = csv.writer(output)

    headers = ["Timestamp (UTC)", "Transaction ID"]
    if include_account_col:
        headers.append("Account ID")
    headers.extend(
        [
            "Type",
            "Amount (INR)",
            "Formatted INR",
            "Counterparty Account",
            "Description",
            "Flagged",
            "Flag Reason",
        ]
    )
    writer.writerow(headers)

    for tx in transactions:
        row = [
            tx.get("timestamp", ""),
            tx.get("transaction_id", ""),
        ]
        if include_account_col:
            row.append(tx.get("account_id", ""))
        row.extend(
            [
                tx.get("type", ""),
                f"{tx.get('amount', '0.00')}",
                format_inr(tx.get("amount", "0.00")),
                tx.get("counterparty_account_id", ""),
                tx.get("description", ""),
                "YES" if tx.get("flagged") else "NO",
                tx.get("flag_reason", ""),
            ]
        )
        writer.writerow(row)

    csv_bytes = output.getvalue().encode("utf-8-sig")
    return Response(
        csv_bytes,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=Config.DEBUG)

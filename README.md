# CloudBank Analytics (INR / ₹)

CloudBank Analytics is a production-ready cloud-hosted banking data analytics and compliance reporting application denominated in **Indian Rupees (INR / ₹)**. It is built with **Python**, **Flask**, **Werkzeug**, **boto3**, **Amazon DynamoDB**, **Amazon SNS**, **AWS IAM**, and **AWS EC2 (Amazon Linux)** in `ap-south-1` (Mumbai).

---

## Project Structure

```text
cloudbank-analytics/
├── app.py                  # Flask application factory, routes, CSRF, RBAC, CSV export
├── config.py               # Environment-driven configuration & INR compliance thresholds
├── aws_services.py         # IAM-authenticated boto3 factory (DynamoDB + SNS) & format_inr
├── banking_logic.py        # Decimal INR ledger, atomic ConditionExpressions, AML velocity rules
├── create_tables.py        # Idempotent DynamoDB table & GSI provisioning script
├── requirements.txt        # Python dependencies
├── .env.example            # Environment variable template
├── deploy/
│   ├── iam-policy.json     # Least-privilege IAM policy for EC2 role (ap-south-1)
│   ├── cloudbank.service   # systemd unit file for Gunicorn
│   └── nginx-cloudbank.conf# Nginx reverse proxy configuration
├── static/
│   ├── css/style.css       # Responsive fintech UI styles
│   └── js/main.js          # Client-side validation, nav toggle, preset pills
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── transfer.html
│   ├── history.html
│   ├── analytics.html
│   └── error.html
└── tests/
    └── test_cloudbank.py   # Automated test suite with mock DynamoDB & SNS
```

---

## DynamoDB Schema (`ap-south-1`)

1. **`CloudBank_Users`** (`PAY_PER_REQUEST`)
   - Partition Key: `account_id` (`S`) — 10-digit Indian-style account number (`1000XXXXXX`)
   - Global Secondary Index: `email-index` on `email` (`S`, `ProjectionType: ALL`)
   - Attributes: `full_name`, `email`, `password_hash`, `role` (`customer` | `analyst`), `balance` (`Decimal`), `currency` (`"INR"`), `created_at` (ISO-8601 UTC), `status` (`"ACTIVE"`)

2. **`CloudBank_Transactions`** (`PAY_PER_REQUEST`)
   - Partition Key: `account_id` (`S`)
   - Sort Key: `timestamp` (`S`, ISO-8601 UTC)
   - Attributes: `transaction_id`, `type` (`DEPOSIT` | `WITHDRAWAL` | `TRANSFER_IN` | `TRANSFER_OUT`), `amount` (`Decimal`), `counterparty_account_id`, `description`, `flagged` (`bool`), `flag_reason`

---

## Local Development Setup

```bash
cd cloudbank-analytics
python3 -m venv .venv
source .venv/bin/activate        # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

If using DynamoDB Local (`http://localhost:8000`), set `DYNAMODB_ENDPOINT_URL=http://localhost:8000` in `.env`, then create tables and start Flask:

```bash
python create_tables.py
python app.py
```

Run the automated test suite (no live AWS credentials required):

```bash
python -m unittest discover -s tests -v
```

---

## Least-Privilege AWS IAM Policy (`ap-south-1`)

Attach this policy to the EC2 Instance Role (replace `<AWS_ACCOUNT_ID>` and `<SNS_TOPIC_NAME>` with your AWS account ID and SNS topic name). Note that `CloudBank_Users/index/*` is included so `email-index` GSI queries succeed during login and registration.

Also stored in `deploy/iam-policy.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudBankDynamoDBTables",
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:Query",
        "dynamodb:Scan"
      ],
      "Resource": [
        "arn:aws:dynamodb:ap-south-1:<AWS_ACCOUNT_ID>:table/CloudBank_Users",
        "arn:aws:dynamodb:ap-south-1:<AWS_ACCOUNT_ID>:table/CloudBank_Users/index/*",
        "arn:aws:dynamodb:ap-south-1:<AWS_ACCOUNT_ID>:table/CloudBank_Transactions"
      ]
    },
    {
      "Sid": "CloudBankSNSComplianceAlerts",
      "Effect": "Allow",
      "Action": [
        "sns:Publish"
      ],
      "Resource": "arn:aws:sns:ap-south-1:<AWS_ACCOUNT_ID>:<SNS_TOPIC_NAME>"
    }
  ]
}
```

> **Note for initial provisioning:** If you run `python create_tables.py` from the EC2 instance rather than AWS Console/CloudFormation, temporarily grant `dynamodb:CreateTable` and `dynamodb:DescribeTable` on those table ARNs (or run `create_tables.py` from an admin CLI session), then keep only the runtime policy above on the EC2 role.

---

## Step-by-Step AWS EC2 (Amazon Linux 2023) Deployment Guide

### 1. Create DynamoDB Tables & SNS Topic (`ap-south-1`)

1. Create an Amazon SNS Standard Topic in **ap-south-1 (Mumbai)** (e.g., `CloudBankComplianceAlerts`), subscribe your compliance team's email, and confirm the subscription. Copy its ARN:
   `arn:aws:sns:ap-south-1:<AWS_ACCOUNT_ID>:CloudBankComplianceAlerts`
2. Create an IAM Policy using `deploy/iam-policy.json` and attach it to an IAM Role (e.g., `CloudBankEC2Role`) with trusted entity **EC2**.

### 2. Launch EC2 & Configure Security Group

1. Launch an **Amazon Linux 2023** EC2 instance in `ap-south-1` and attach **`CloudBankEC2Role`**.
2. Configure the EC2 **Security Group** inbound rules:
   - **SSH (TCP 22):** Your trusted admin IP (`/32`)
   - **HTTP (TCP 80):** `0.0.0.0/0` (for Nginx)
   - **HTTPS (TCP 443):** `0.0.0.0/0` (recommended once TLS/Certbot is configured)
   - *(Keep Gunicorn port `8000` closed externally; Nginx proxies `80 -> 127.0.0.1:8000`.)*

### 3. Install Python 3, Nginx, and Application Dependencies

SSH into your EC2 instance (`ssh -i your-key.pem ec2-user@<EC2_PUBLIC_IP>`) and run:

```bash
# Update packages and install Python 3, pip, git, and Nginx
sudo dnf update -y
sudo dnf install -y python3 python3-pip git nginx

# Prepare application directory
sudo mkdir -p /opt/cloudbank-analytics
sudo chown -R ec2-user:ec2-user /opt/cloudbank-analytics

# Copy or clone your repository into /opt/cloudbank-analytics
cd /opt/cloudbank-analytics
# git clone <your-repo-url> .

# Create virtual environment and install dependencies (includes gunicorn)
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure Environment Variables (`.env`)

Generate a strong Flask `SECRET_KEY` and create `/opt/cloudbank-analytics/.env`:

```bash
cp .env.example .env
python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(32))"
```

Edit `/opt/cloudbank-analytics/.env` (restrict permissions with `chmod 600 .env`):

```ini
FLASK_ENV=production
SECRET_KEY=<paste-64-char-hex-key>
SESSION_COOKIE_SECURE=false   # Set to true when serving over HTTPS

AWS_REGION=ap-south-1
DYNAMODB_USERS_TABLE=CloudBank_Users
DYNAMODB_TRANSACTIONS_TABLE=CloudBank_Transactions
DYNAMODB_ENDPOINT_URL=

SNS_TOPIC_ARN=arn:aws:sns:ap-south-1:<AWS_ACCOUNT_ID>:CloudBankComplianceAlerts

SUSPICIOUS_THRESHOLD_INR=50000
RAPID_TX_WINDOW_MINUTES=5
RAPID_TX_MAX_COUNT=3
RAPID_TX_CUMULATIVE_INR=100000
ANALYST_REGISTRATION_CODE=ChangeMeAnalystInvite2026
```

Provision the DynamoDB tables (using an admin AWS CLI profile or temporary `CreateTable` permission):

```bash
source /opt/cloudbank-analytics/.venv/bin/activate
python create_tables.py
```

### 5. Configure `systemd` Service for Gunicorn

```bash
sudo cp /opt/cloudbank-analytics/deploy/cloudbank.service /etc/systemd/system/cloudbank.service
sudo systemctl daemon-reload
sudo systemctl enable cloudbank
sudo systemctl start cloudbank
sudo systemctl status cloudbank
```

View live logs anytime:

```bash
sudo journalctl -u cloudbank -f
```

### 6. Configure Nginx Reverse Proxy

```bash
sudo cp /opt/cloudbank-analytics/deploy/nginx-cloudbank.conf /etc/nginx/conf.d/cloudbank.conf
sudo nginx -t
sudo systemctl enable nginx
sudo systemctl restart nginx
```

Verify the health endpoint:

```bash
curl -s http://127.0.0.1/health
# {"currency":"INR","service":"cloudbank-analytics","status":"ok"}
```

Once verified, open `http://<EC2_PUBLIC_IP>/` in your browser. For production HTTPS, point a domain to the EC2 IP, install Certbot (`sudo dnf install -y certbot python3-certbot-nginx`), run `sudo certbot --nginx -d yourdomain.in`, and set `SESSION_COOKIE_SECURE=true` in `.env` followed by `sudo systemctl restart cloudbank`.

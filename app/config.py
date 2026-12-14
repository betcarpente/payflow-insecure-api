import os

APP_NAME = "PayFlow Merchant API (Intentionally Insecure Lab)"
APP_VERSION = "1.0.0"
DATABASE_PATH = os.getenv("PAYFLOW_DB_PATH", "/tmp/payflow.db")

# Secrets are injected through environment variables (GitHub Secrets, GCP Secret Manager...).
# The previous hardcoded values are considered compromised and have been revoked.
JWT_SIGNING_KEY = os.getenv("PAYFLOW_JWT_SIGNING_KEY")
STRIPE_WEBHOOK_SECRET = os.getenv("PAYFLOW_STRIPE_WEBHOOK_SECRET")

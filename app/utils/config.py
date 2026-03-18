from __future__ import annotations

import os

from dotenv import load_dotenv

load_dotenv()

OPENCTI_BASE_URL = os.getenv("OPENCTI_BASE_URL", "").rstrip("/")
OPENCTI_TOKEN = os.getenv("OPENCTI_TOKEN", "")
XSOAR_BASE_URL = os.getenv("XSOAR_BASE_URL", "").rstrip("/")
XSOAR_API_KEY = os.getenv("XSOAR_API_KEY", "")
APP_ENV = os.getenv("APP_ENV", "prod")
CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "900"))
VERIFY_SSL = os.getenv("VERIFY_SSL", "true").lower() == "true"
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "30"))
USE_MOCK_DATA = os.getenv("USE_MOCK_DATA", "false").lower() == "true"

# Startup guard: never allow mock data in production.
if APP_ENV == "prod" and USE_MOCK_DATA:
    raise RuntimeError(
        "USE_MOCK_DATA=true is not permitted when APP_ENV=prod. "
        "Set USE_MOCK_DATA=false or change APP_ENV to 'dev'."
    )

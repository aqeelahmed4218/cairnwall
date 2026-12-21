"""Paths and defaults. Everything can be overridden with CAIRNWALL_* environment variables."""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _path(name, default):
    return Path(os.environ.get(name, default)).resolve()


DATA_DIR = _path("CAIRNWALL_DATA_DIR", ROOT / "data")
WAF_DIR = _path("CAIRNWALL_WAF_DIR", ROOT / "engine" / "waf")
GENERATED_DIR = WAF_DIR / "generated"
UI_DIR = _path("CAIRNWALL_UI_DIR", ROOT)
CADDYFILE = _path("CAIRNWALL_CADDYFILE", ROOT / "engine" / "Caddyfile")
AUDIT_LOG = _path("CAIRNWALL_AUDIT_LOG", DATA_DIR / "audit.log")
DB_PATH = DATA_DIR / "cairnwall.db"
MODELS_DIR = DATA_DIR / "models"
# A model trained at image build time ships here and is used until the first retrain.
SEED_MODEL = _path("CAIRNWALL_SEED_MODEL", ROOT / "server" / "seed-model.json")

API_HOST = os.environ.get("CAIRNWALL_API_HOST", "127.0.0.1")
API_PORT = int(os.environ.get("CAIRNWALL_API_PORT", "9000"))
CADDY_ADMIN = os.environ.get("CAIRNWALL_CADDY_ADMIN", "http://127.0.0.1:2019")

# Tunables an administrator can change from the console (stored in the database).
DEFAULT_SETTINGS = {
    "engine_mode": "On",          # Coraza SecRuleEngine: On | DetectionOnly | Off
    "paranoia": 1,                # CRS blocking paranoia level 1-4
    "inbound_threshold": 5,       # CRS inbound anomaly threshold (5 = one critical match)
    "ml_mode": "block",           # off | monitor | assist | block
    "ml_threshold": 90,           # ML score (0-100) at which the ML rule fires
    "auto_label_crs": True,       # CRS high-confidence blocks become weak 'malicious' labels
    "auto_retrain_after": 10,     # new analyst labels that trigger a candidate retrain
    "auto_promote": False,        # never swap models without a human unless explicitly enabled
}

MAX_AUDIT_BYTES = 50 * 1024 * 1024
EVENT_RETENTION = 50_000


def ensure_dirs():
    for d in (DATA_DIR, MODELS_DIR, GENERATED_DIR):
        d.mkdir(parents=True, exist_ok=True)

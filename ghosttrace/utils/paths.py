import os
from pathlib import Path

GHOSTTRACE_DIR = Path.home() / ".ghosttrace"
MODELS_DIR = GHOSTTRACE_DIR / "models"
REPORTS_DIR = GHOSTTRACE_DIR / "reports"
KB_DIR = GHOSTTRACE_DIR / "kb"

CONFIG_PATH = GHOSTTRACE_DIR / "config.toml"
DB_PATH = GHOSTTRACE_DIR / "ghosttrace.db"

def init_paths():
    for d in [GHOSTTRACE_DIR, MODELS_DIR, REPORTS_DIR, KB_DIR]:
        d.mkdir(parents=True, exist_ok=True)

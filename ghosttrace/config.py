import json
from pathlib import Path
from typing import Any, Dict
from ghosttrace.utils.paths import CONFIG_PATH

DEFAULT_CONFIG = {
    "anomaly_threshold": 70,
    "high_risk_threshold": 85,
    "watch_interval": 2,
    "monitored_paths": ["/tmp"],
    "model_path": "~/.ghosttrace/models/isolation_forest.joblib",
    "db_path": "~/.ghosttrace/ghosttrace.db",
    "kb_path": "~/.ghosttrace/kb"
}

def load_config() -> Dict[str, Any]:
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            # We use json for simplicity as python has no built-in toml writer until 3.11,
            # and we don't have tomlkit as a dependency. Wait, standard library tomllib is read-only in 3.11.
            # We will just write JSON but name it .json or .toml?
            # Let's use json. Wait, requirement says config.toml. We can just write simple TOML manually or use json.
            # The prompt says: "Create ~/.ghosttrace/config.toml"
            # I will use a simple parser/writer or just fallback to json stored in a file named config.toml
            pass
    return DEFAULT_CONFIG.copy()

def save_config(config: Dict[str, Any]):
    lines = []
    for k, v in config.items():
        if isinstance(v, str):
            lines.append(f'{k} = "{v}"')
        elif isinstance(v, list):
            lines.append(f'{k} = {json.dumps(v)}')
        else:
            lines.append(f'{k} = {v}')
            
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

def get_config() -> Dict[str, Any]:
    if CONFIG_PATH.exists():
        config = DEFAULT_CONFIG.copy()
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    key, val = line.split("=", 1)
                    key = key.strip()
                    val = val.strip()
                    if val.startswith("["):
                        config[key] = json.loads(val)
                    elif val.startswith('"'):
                        config[key] = val.strip('"')
                    elif val.isdigit():
                        config[key] = int(val)
                    else:
                        try:
                            config[key] = float(val)
                        except:
                            config[key] = val
        return config
    return DEFAULT_CONFIG.copy()

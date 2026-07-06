"""Config loader — YAML config file or CLI args."""

from pathlib import Path
from typing import Optional
import yaml


DEFAULT_CONFIG = {
    "targets": {},
    "settings": {
        "max_iterations": 10,
        "timeout_seconds": 600,
        "required_passes": 2,
        "output_dir": "~/recon-loops",
    },
}


def load_config(config_path: Optional[str] = None) -> dict:
    """Load config from YAML file, falling back to defaults."""
    if not config_path:
        return DEFAULT_CONFIG.copy()

    path = Path(config_path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")

    with open(path) as f:
        user_config = yaml.safe_load(f) or {}

    # Merge with defaults
    config = DEFAULT_CONFIG.copy()
    if "targets" in user_config:
        config["targets"] = user_config["targets"]
    if "settings" in user_config:
        for k, v in user_config["settings"].items():
            config["settings"][k] = v

    return config


def parse_target_arg(target_str: str):
    """Parse --target value: 'domain' or 'domain:ip'."""
    if ":" in target_str and not target_str.startswith("["):
        parts = target_str.rsplit(":", 1)
        # Heuristic: if the last part looks like an IP, split
        parts[-1] = parts[-1].replace(".", "").replace(":", "")
        if parts[-1].isdigit():
            return target_str.rsplit(":", 1)[0], target_str.rsplit(":", 1)[1]
    return target_str, None

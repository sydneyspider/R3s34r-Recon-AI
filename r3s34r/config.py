"""Configuration for r3s34r.

A single JSON config at ~/.config/r3s34r/config.json holds AI keys (free and
paid) and default settings. Environment variables of the same name ALWAYS win
over the file, so you can keep keys in ~/.bashrc instead if you prefer.
No third-party dependencies — standard library only.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

CONFIG_DIR = Path(os.path.expanduser("~/.config/r3s34r"))
CONFIG_PATH = CONFIG_DIR / "config.json"

# Environment variable that holds each provider's key. gemini also accepts
# GOOGLE_API_KEY. ollama is local and needs no key.
PROVIDER_ENV = {
    "groq": "GROQ_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "mistral": "MISTRAL_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "cerebras": "CEREBRAS_API_KEY",
    "together": "TOGETHER_API_KEY",
    "openai": "OPENAI_API_KEY",       # paid
    "anthropic": "ANTHROPIC_API_KEY",  # paid
    "ollama": "",                      # local, no key
}

FREE_PROVIDERS = ["groq", "gemini", "mistral", "openrouter", "cerebras", "together"]
PAID_PROVIDERS = ["openai", "anthropic"]
DEFAULT_ORDER = FREE_PROVIDERS + PAID_PROVIDERS + ["ollama"]

DEFAULT_SETTINGS = {
    "rps": 5,          # global request rate ceiling passed to tools
    "threads": 20,     # concurrency ceiling passed to tools
    "profile": "standard",
    "workdir": "~/r3s34r",
    "user_agent": "r3s34r (authorized security research)",
    "identify_header": "",   # e.g. "X-Bug-Bounty: yourhandle"
}


def default_config() -> dict:
    return {
        "ai": {
            # Paste keys here OR export them in your shell (env wins).
            "providers": {name: "" for name in PROVIDER_ENV if name != "ollama"},
            "order": DEFAULT_ORDER,
            "model_overrides": {},   # e.g. {"groq": "openai/gpt-oss-120b"}
            "enable_ollama": False,
        },
        "settings": dict(DEFAULT_SETTINGS),
    }


def load() -> dict:
    """Load config from file (if present) merged over defaults."""
    cfg = default_config()
    if CONFIG_PATH.exists():
        try:
            data = json.loads(CONFIG_PATH.read_text())
        except json.JSONDecodeError as e:
            raise SystemExit(f"config: {CONFIG_PATH} is not valid JSON: {e}")
        _deep_merge(cfg, data)
    return cfg


def init(force: bool = False) -> Path:
    """Write a template config. Refuses to clobber unless force=True."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_PATH.exists() and not force:
        return CONFIG_PATH
    CONFIG_PATH.write_text(json.dumps(default_config(), indent=2) + "\n")
    try:
        os.chmod(CONFIG_PATH, 0o600)  # keys live here; keep it private
    except OSError:
        pass
    return CONFIG_PATH


def api_key(cfg: dict, provider: str) -> str:
    """Resolve a provider key: environment first, then config file."""
    if provider == "gemini":
        for env in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
            if os.environ.get(env):
                return os.environ[env]
    env_name = PROVIDER_ENV.get(provider, "")
    if env_name and os.environ.get(env_name):
        return os.environ[env_name]
    return (cfg.get("ai", {}).get("providers", {}) or {}).get(provider, "") or ""


def setting(cfg: dict, key: str):
    return cfg.get("settings", {}).get(key, DEFAULT_SETTINGS.get(key))


def workdir(cfg: dict) -> Path:
    return Path(os.path.expanduser(str(setting(cfg, "workdir"))))


def _deep_merge(base: dict, over: dict) -> None:
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v

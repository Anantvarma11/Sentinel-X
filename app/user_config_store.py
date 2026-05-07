"""Persist user LLM preferences under the OS config directory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from platformdirs import user_config_dir
from pydantic import BaseModel, Field

ProviderLiteral = Literal["anthropic", "openai", "deepseek"]


class UserLLMConfig(BaseModel):
    """On-disk schema for `config.json`."""

    provider: ProviderLiteral
    api_key: str = Field(min_length=1)
    api_base: str | None = None
    model: str = Field(min_length=1)
    chat_model: str | None = None
    timeout_seconds: float = 120.0
    max_tokens: int = 4096
    temperature: float = 0.2


def config_dir() -> Path:
    return Path(user_config_dir("sentinel-x", appauthor=False))


def config_path() -> Path:
    return config_dir() / "config.json"


def ensure_config_dir() -> Path:
    d = config_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d


def load_user_llm_config() -> UserLLMConfig | None:
    path = config_path()
    if not path.is_file():
        return None
    try:
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        return UserLLMConfig.model_validate(data)
    except (json.JSONDecodeError, ValueError, OSError):
        return None


def save_user_llm_config(cfg: UserLLMConfig) -> Path:
    ensure_config_dir()
    path = config_path()
    path.write_text(cfg.model_dump_json(indent=2), encoding="utf-8")
    return path

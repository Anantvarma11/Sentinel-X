"""Application settings loaded from environment and optional `.env` file."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Network-related defaults plus optional LLM overrides.

    Resolution order for the active model: `SENTINEL_*` env → saved CLI config
    (`sentinel-x configure`) → legacy `DEEPSEEK_*` env vars.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Unified overrides (optional; highest precedence when API key set) ---
    sentinel_provider: str = ""
    sentinel_api_key: str = ""
    sentinel_api_base: str = ""
    sentinel_model: str = ""
    sentinel_chat_model: str = ""
    sentinel_timeout_seconds: float = 120.0
    sentinel_max_tokens: int = 4096
    sentinel_temperature: float = 0.2

    # --- Legacy DeepSeek env names (still supported) ---
    deepseek_api_key: str = ""
    deepseek_api_base: str = "https://api.deepseek.com"
    # Reasoning agent graph (R1-class when using DeepSeek hosted names).
    deepseek_model: str = "deepseek-reasoner"
    # Faster model for conversational `/chat` (can equal deepseek_model if desired).
    deepseek_chat_model: str = "deepseek-chat"
    deepseek_timeout_seconds: float = 120.0
    deepseek_max_tokens: int = 4096
    deepseek_temperature: float = 0.2

    # --- Offline / heuristic (no vendor API) ---
    # Force heuristic analyze + offline chat copy (no cloud LLM).
    sentinel_offline: bool = False
    # When true (default), `analyze` runs offline heuristics if no API key is set.
    sentinel_heuristic_fallback: bool = True
    # When true (default), failed vendor LLM calls (balance, auth, rate limit, etc.) fall back to heuristics for analyze/chat.
    sentinel_fallback_on_vendor_error: bool = True

    # --- Local SQLite (audit trail; no remote database) ---
    sentinel_db_enabled: bool = True
    sentinel_db_path: str = ""

    # --- Local host telemetry (read-only summary via psutil; not a vulnerability scan) ---
    sentinel_host_scan_enabled: bool = True

    # --- Session memory (SQLite): prior analyze/chat turns recalled into prompts ---
    sentinel_session_memory_enabled: bool = True

    # --- Local probe bundle (interfaces, listeners, localhost TCP sweep; optional nmap) ---
    sentinel_probe_scan_enabled: bool = True
    sentinel_probe_localhost_ports: str = (
        "21,22,23,25,53,80,110,135,139,143,443,445,993,995,"
        "1433,3306,3389,5432,5900,6379,8080,8443,9200,27017"
    )
    sentinel_probe_connect_timeout_seconds: float = 0.35
    sentinel_probe_max_concurrency: int = 80
    sentinel_probe_ipv6_localhost: bool = False
    # Requires `nmap` on PATH; set target only for hosts/networks you may legally scan.
    sentinel_nmap_enabled: bool = False
    sentinel_nmap_target: str = ""
    sentinel_nmap_timeout_seconds: float = 180.0
    # fast | service | vuln — vuln runs NSE vuln scripts (slow; often needs privileges).
    sentinel_nmap_profile: str = "fast"
    # Comma-separated hosts/IPs for TCP connect probe (same port list as localhost). Empty = skip.
    sentinel_probe_tcp_targets: str = ""

    # --- Optional ClamAV file scan (paths you explicitly allow) ---
    sentinel_clamav_enabled: bool = False
    sentinel_clamav_paths: str = ""
    sentinel_clamav_timeout_seconds: float = 300.0
    # auto | clamscan | clamdscan — auto prefers daemon client when on PATH.
    sentinel_clamav_mode: str = "auto"

    # --- Optional YARA (pip install 'sentinel-x-ai[security]'; needs libyara) ---
    sentinel_yara_enabled: bool = False
    # Comma-separated rule files or directories containing .yar/.yara
    sentinel_yara_rules: str = ""
    # Comma scan roots; if empty, reuses SENTINEL_CLAMAV_PATHS when set
    sentinel_yara_scan_paths: str = ""
    sentinel_yara_max_files: int = 8000
    sentinel_yara_timeout_seconds: float = 180.0
    sentinel_yara_max_file_mb: float = 32.0

    # --- Client “network” context (public egress metadata only) ---
    # Only honor X-Forwarded-For when this API sits behind a trusted reverse proxy.
    trust_forwarded_for: bool = False
    public_ip_lookup_enabled: bool = True


@lru_cache
def get_settings() -> Settings:
    return Settings()

"""
FastAPI surface for Sentinel-X.

POST /analyze runs the LangGraph workflow (Claude, GPT, or DeepSeek — see CLI configure).
POST /chat uses the same active chat model.

Public “network lookup” enriches the observed client egress IP (geo/ASN/ISP) —
not internal LAN scanning.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from app.config import Settings, get_settings
from app.llm.active_llm import llm_is_configured, resolve_active_llm_config
from app.logging_config import configure_logging, get_logger
from app.services.host_posture import merge_host_posture
from app.services.http_network import build_network_snapshot
from app.services.probe_scan import merge_probe_scan
from app.services.malware_scan import merge_malware_scan
from app.services.yara_scan import merge_yara_scan
from app.llm.vendor_errors import http_error_detail, suggested_http_status
from app.pipeline import run_analysis as pipeline_run_analysis
from app.pipeline import run_chat_turn as pipeline_run_chat_turn

configure_logging()
log = get_logger("sentinel.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if llm_is_configured():
        cfg = resolve_active_llm_config()
        log.info(
            "Sentinel-X ready — provider=%s agent_model=%s chat_model=%s",
            cfg.provider.value,
            cfg.model,
            cfg.chat_model,
        )
    else:
        log.warning(
            "Sentinel-X starting without a cloud LLM — analyze uses offline heuristics; "
            "chat returns offline guidance. Run `sentinel-x configure` or set API keys."
        )
    yield


app = FastAPI(
    title="Sentinel-X",
    description=(
        "Multi-agent cybersecurity analysis (AEGIS + specialists). "
        "Requires LLM credentials (sentinel-x configure or env). Optional public-IP enrichment describes "
        "egress metadata only — not LAN discovery. Responses may include read-only host posture "
        "and local probe_scan (interfaces, listeners, TCP checks; optional nmap), optional ClamAV/YARA file scans "
        "machine running this API. Enable deeper checks via env: SENTINEL_PROBE_TCP_TARGETS, SENTINEL_NMAP_*, "
        "SENTINEL_CLAMAV_*, SENTINEL_YARA_* — operators must stay within authorization/policy."
    ),
    version="1.8.1",
    lifespan=lifespan,
)


def settings_dep() -> Settings:
    return get_settings()


class AnalyzeRequest(BaseModel):
    query: str = Field(..., min_length=1, description="Natural-language security scenario or IOC context.")
    session_id: str | None = Field(
        default=None,
        description="Optional session key — prior analyze/chat turns recalled from SQLite when DB + session memory enabled.",
    )
    public_ip_override: str | None = Field(
        default=None,
        description="Optional IPv4/IPv6 for enrichment when NAT obscures the transport peer.",
    )
    skip_public_ip_lookup: bool = Field(
        default=False,
        description="If true, observed IP is recorded but enrichment HTTP call is skipped.",
    )
    include_local_host_scan: bool = Field(
        default=True,
        description=(
            "When true (default), attach host posture (psutil), probe_scan, malware_scan (ClamAV), "
            "and yara_scan from this API host per env configuration."
        ),
    )


class AnalyzeResponse(BaseModel):
    analysis: str
    risk: str
    actions: list[str]
    network_context: dict[str, Any] | None = None
    probe_scan: dict[str, Any] | None = Field(
        default=None,
        description="Structured local probes (subset of network_context.probe_scan) for convenience.",
    )
    malware_scan: dict[str, Any] | None = Field(
        default=None,
        description="Optional ClamAV summary (subset of network_context.malware_scan) when enabled.",
    )
    yara_scan: dict[str, Any] | None = Field(
        default=None,
        description="Optional YARA summary when sentinel-x-ai[security] + env enabled.",
    )
    mode: str | None = Field(
        default=None,
        description="llm | offline | offline_fallback (heuristic after vendor billing/auth/rate-limit failure).",
    )


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1)
    history: list[ChatMessage] = Field(default_factory=list, max_length=24)
    session_id: str | None = None
    public_ip_override: str | None = None
    skip_public_ip_lookup: bool = False
    include_local_host_scan: bool = True


class ChatResponse(BaseModel):
    reply: str


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "sentinel-x"}


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze(
    request: Request,
    body: AnalyzeRequest,
    settings: Annotated[Settings, Depends(settings_dep)],
) -> AnalyzeResponse:
    snapshot = await build_network_snapshot(
        request,
        settings,
        public_ip_override=body.public_ip_override,
        skip_public_lookup=body.skip_public_ip_lookup,
    )
    skip_local = not body.include_local_host_scan
    snapshot = merge_host_posture(snapshot, settings, skipped_by_request=skip_local)
    snapshot = await merge_probe_scan(snapshot, settings, skipped_by_request=skip_local)
    snapshot = await merge_malware_scan(snapshot, settings, skipped_by_request=skip_local)
    snapshot = await merge_yara_scan(snapshot, settings, skipped_by_request=skip_local)

    try:
        out = await pipeline_run_analysis(body.query, snapshot, session_id=body.session_id)
    except RuntimeError as exc:
        log.exception("Configuration error")
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        log.exception("Graph invocation failed")
        raise HTTPException(
            status_code=suggested_http_status(exc),
            detail=http_error_detail(exc),
        ) from exc

    analysis = out["analysis"]
    risk = out["risk"]
    actions = out["actions"]

    if not analysis:
        raise HTTPException(status_code=502, detail="Empty analysis result")

    log.info("Analysis complete risk=%s actions=%d", risk, len(actions))
    nc = out.get("network_context") or {}
    probe = nc.get("probe_scan") if isinstance(nc, dict) else None
    mw = nc.get("malware_scan") if isinstance(nc, dict) else None
    yr = nc.get("yara_scan") if isinstance(nc, dict) else None
    return AnalyzeResponse(
        analysis=analysis,
        risk=risk,
        actions=actions,
        network_context=out["network_context"],
        probe_scan=probe if isinstance(probe, dict) else None,
        malware_scan=mw if isinstance(mw, dict) else None,
        yara_scan=yr if isinstance(yr, dict) else None,
        mode=out.get("mode"),
    )


@app.post("/chat", response_model=ChatResponse)
async def chat(
    request: Request,
    body: ChatRequest,
    settings: Annotated[Settings, Depends(settings_dep)],
) -> ChatResponse:
    snapshot = await build_network_snapshot(
        request,
        settings,
        public_ip_override=body.public_ip_override,
        skip_public_lookup=body.skip_public_ip_lookup,
    )
    skip_local = not body.include_local_host_scan
    snapshot = merge_host_posture(snapshot, settings, skipped_by_request=skip_local)
    snapshot = await merge_probe_scan(snapshot, settings, skipped_by_request=skip_local)
    snapshot = await merge_malware_scan(snapshot, settings, skipped_by_request=skip_local)
    snapshot = await merge_yara_scan(snapshot, settings, skipped_by_request=skip_local)

    hist = [(m.role, m.content) for m in body.history]
    try:
        reply = await pipeline_run_chat_turn(
            body.message,
            history=hist,
            network_snapshot=snapshot,
            session_id=body.session_id,
        )
    except Exception as exc:
        log.exception("Chat completion failed")
        raise HTTPException(
            status_code=suggested_http_status(exc),
            detail=http_error_detail(exc),
        ) from exc

    return ChatResponse(reply=reply)

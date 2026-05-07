"""
Map vendor SDK errors (OpenAI-compatible, Anthropic) to operator-facing copy and fallback policy.

402 / insufficient balance is a provider account issue — not an application defect.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any


def _walk_exceptions(exc: BaseException | None) -> Iterator[BaseException]:
    """Depth-first walk of __cause__ / __context__ (deduped)."""
    if exc is None:
        return
    # LangGraph / asyncio may nest failures in ExceptionGroup (Python 3.11+).
    if isinstance(exc, BaseExceptionGroup):
        for sub in exc.exceptions:
            yield from _walk_exceptions(sub)
        return

    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        e = stack.pop()
        i = id(e)
        if i in seen:
            continue
        seen.add(i)
        yield e
        if e.__cause__ is not None:
            stack.append(e.__cause__)
        ctx = e.__context__
        if ctx is not None and ctx is not e.__cause__:
            stack.append(ctx)


def _status_code(e: BaseException) -> int | None:
    return getattr(e, "status_code", None) if isinstance(getattr(e, "status_code", None), int) else None


def _lower_blob(e: BaseException) -> str:
    parts = [str(e).lower(), getattr(e, "message", "") or ""]
    body = getattr(e, "body", None)
    if isinstance(body, dict):
        try:
            parts.append(str(body).lower())
        except Exception:
            pass
    return " ".join(parts)


@dataclass(frozen=True)
class VendorFailure:
    """Classification for UX and optional heuristic fallback."""

    kind: str  # insufficient_balance | authentication | rate_limit | permission | connection | unknown_http
    status_code: int | None
    summary: str


def classify_vendor_failure(exc: BaseException) -> VendorFailure | None:
    """Return a classification if this looks like a vendor HTTP/SDK failure."""
    try:
        from anthropic import APIConnectionError as AConn
        from anthropic import APIStatusError as AStat
        from anthropic import RateLimitError as ARate
    except ImportError:
        AConn = AStat = ARate = None  # type: ignore[assignment]

    try:
        from openai import APIConnectionError as OConn
        from openai import APIStatusError as OStat
        from openai import RateLimitError as ORate
    except ImportError:
        OConn = OStat = ORate = None  # type: ignore[assignment]

    for e in _walk_exceptions(exc):
        blob = _lower_blob(e)

        if AConn and isinstance(e, AConn):
            return VendorFailure("connection", None, "Could not reach the LLM API (network or TLS).")
        if OConn and isinstance(e, OConn):
            return VendorFailure("connection", None, "Could not reach the LLM API (network or TLS).")

        if ARate and isinstance(e, ARate):
            return VendorFailure("rate_limit", _status_code(e), "LLM rate limit exceeded.")
        if ORate and isinstance(e, ORate):
            return VendorFailure("rate_limit", _status_code(e), "LLM rate limit exceeded.")

        if "insufficient balance" in blob or "payment required" in blob:
            sc = _status_code(e)
            return VendorFailure(
                "insufficient_balance",
                sc if isinstance(sc, int) else 402,
                "LLM account has insufficient balance or billing blocked.",
            )

        is_vendor_http = (AStat is not None and isinstance(e, AStat)) or (OStat is not None and isinstance(e, OStat))
        if not is_vendor_http:
            continue

        code = _status_code(e)
        if code == 402:
            return VendorFailure("insufficient_balance", 402, "LLM account has insufficient balance or billing blocked.")
        if code == 401 or "invalid api key" in blob or "incorrect api key" in blob:
            return VendorFailure("authentication", code or 401, "LLM API rejected the key (invalid or revoked).")
        if code == 429:
            return VendorFailure("rate_limit", 429, "LLM rate limit exceeded.")
        if code == 403:
            return VendorFailure("permission", 403, "LLM API denied permission for this request.")
        if code is not None and code >= 500:
            return VendorFailure("unknown_http", code, f"LLM provider returned HTTP {code}.")
        if code is not None:
            return VendorFailure("unknown_http", code, f"LLM provider returned HTTP {code}.")

    return None


def should_fallback_to_heuristic(exc: BaseException) -> bool:
    """True when offline heuristics are a reasonable substitute for a failed vendor call."""
    vf = classify_vendor_failure(exc)
    if vf is None:
        return False
    return vf.kind in (
        "insufficient_balance",
        "authentication",
        "rate_limit",
        "permission",
        "connection",
    )


def format_vendor_failure_banner(exc: BaseException) -> str:
    """Short Markdown preamble prepended to offline fallback reports."""
    vf = classify_vendor_failure(exc)
    if vf is None:
        return "_The configured LLM API failed; heuristic triage follows._"
    if vf.kind == "insufficient_balance":
        return (
            "_**LLM API:** insufficient balance or billing (HTTP 402). "
            "Add credits or switch provider — offline **heuristic** triage is shown below._"
        )
    if vf.kind == "authentication":
        return "_**LLM API:** authentication failed — check `sentinel-x configure` / API key._\n\n_Heuristic triage below._"
    if vf.kind == "rate_limit":
        return "_**LLM API:** rate limited — heuristic triage below._"
    if vf.kind == "permission":
        return "_**LLM API:** permission denied — heuristic triage below._"
    if vf.kind == "connection":
        return "_**LLM API:** unreachable — heuristic triage below._"
    return f"_**LLM API:** {vf.summary} Heuristic triage below._"


def format_vendor_api_error_markdown(exc: BaseException) -> str:
    """Full-panel Markdown for TUI / CLI when the graph fails (no fallback)."""
    vf = classify_vendor_failure(exc)
    raw = str(exc).strip()
    lines = ["## LLM API error", ""]
    if vf:
        lines.append(f"**Issue:** {vf.summary}")
        if vf.status_code is not None:
            lines.append(f"**HTTP:** `{vf.status_code}`")
        lines.append("")
    else:
        lines.append(f"`{type(exc).__name__}`")
        if raw:
            lines.append("")
            lines.append(f"```\n{raw[:4000]}\n```")
            lines.append("")
    if vf and vf.kind == "insufficient_balance":
        lines.extend(
            [
                "**What to do:** top up the provider account, use another model/vendor, or enable automatic fallback:",
                "",
                "- Set **`SENTINEL_FALLBACK_ON_VENDOR_ERROR=true`** (default) so **`analyze`** uses offline heuristics when the vendor returns billing/auth/rate-limit errors.",
                "- Or run with **`SENTINEL_OFFLINE=true`** / no API key to force heuristics only.",
                "",
            ]
        )
    elif vf and vf.kind == "authentication":
        lines.extend(
            [
                "**What to do:** run `sentinel-x configure` or fix `SENTINEL_*` / provider environment variables.",
                "",
            ]
        )
    elif vf:
        lines.extend(
            [
                "**What to do:** retry later, check provider status, or keep `SENTINEL_FALLBACK_ON_VENDOR_ERROR=true` for heuristic analyze.",
                "",
            ]
        )
    else:
        lines.extend(["**What to do:** see logs or run `sentinel-x doctor`.", ""])
    return "\n".join(lines)


def http_error_detail(exc: BaseException) -> dict[str, Any]:
    """Structured body for HTTP 502/402 responses when the pipeline does not catch."""
    vf = classify_vendor_failure(exc)
    if vf is None:
        return {"error": "llm_pipeline_failed", "message": str(exc)[:2000]}
    return {
        "error": vf.kind,
        "message": vf.summary,
        "status_code": vf.status_code,
        "detail": str(exc)[:2000],
    }


def suggested_http_status(exc: BaseException) -> int:
    """Prefer REST semantics for known billing/auth failures."""
    vf = classify_vendor_failure(exc)
    if vf is None:
        return 502
    if vf.kind == "insufficient_balance":
        return 402
    if vf.kind == "authentication":
        return 401
    if vf.kind == "rate_limit":
        return 429
    return 502

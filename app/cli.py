"""
Sentinel-X command-line interface (local-first).

Install: pip install .
Usage: sentinel-x tui | sentinel-x analyze | sentinel-x history | sentinel-x chat | …
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Annotated, Any

import psutil
import typer
from rich.syntax import Syntax
from rich.table import Table

from app.cli_configure import register_configure_cli
from app.cli_ui import console, print_analysis_report, print_banner, print_markdown, status_spinner
from app.config import get_settings
from app.llm.active_llm import llm_is_configured, resolve_active_llm_config
from app.logging_config import configure_logging, get_logger
from app.llm.vendor_errors import classify_vendor_failure, format_vendor_api_error_markdown
from app.platform_compat import looks_like_psutil_pid_only_error, psutil_network_table_denied_markdown
from app.pipeline import run_analysis, run_chat_turn, run_chat_turn_stream
from app.services.cli_network import build_cli_network_snapshot
from app.services.probe_scan import format_probe_scan_markdown
from app.services.malware_scan import format_malware_scan_markdown
from app.services.yara_scan import format_yara_scan_markdown
from app.storage.sqlite_store import (
    fetch_analysis_run,
    fetch_session_turns_rows,
    list_recent_analyses,
    list_sessions_overview,
    normalize_session_id,
    read_sentinel_schema_version,
    resolved_db_path,
)

configure_logging()
log = get_logger("sentinel.cli")

app = typer.Typer(
    name="sentinel-x",
    help="Sentinel-X — local multi-agent security assistant (Claude, GPT, or DeepSeek).",
    no_args_is_help=True,
)

register_configure_cli(app)


def _try_version() -> str:
    try:
        from importlib.metadata import version

        return version("sentinel-x-ai")
    except Exception:
        return "0.0.0-dev"


@app.command("version")
def cmd_version() -> None:
    """Print the installed package version."""
    typer.echo(_try_version())


@app.command("tui")
def cmd_tui() -> None:
    """Launch the full-screen Textual UI (sidebar: history, analyze, sessions, doctor, …)."""
    from app.tui import run_tui

    run_tui()


@app.command("doctor")
def cmd_doctor() -> None:
    """Verify configuration. Does not call any vendor API."""
    print_banner()
    s = get_settings()
    table = Table(title="Sentinel-X doctor", show_header=False, border_style="cyan", pad_edge=False)
    table.add_column("Item", style="muted")
    table.add_column("Value")

    table.add_row("Package", _try_version())
    table.add_row("Public IP lookup (ipwho)", "on" if s.public_ip_lookup_enabled else "off")
    table.add_row("Forced offline", "yes" if s.sentinel_offline else "no")
    table.add_row("Heuristic fallback (no key)", "yes" if s.sentinel_heuristic_fallback else "no")
    table.add_row("Host posture (psutil)", "on" if s.sentinel_host_scan_enabled else "off")
    table.add_row("Probe scan (listeners + localhost TCP)", "on" if s.sentinel_probe_scan_enabled else "off")
    table.add_row(
        "nmap (optional)",
        f"on → {s.sentinel_nmap_target!r}"
        if s.sentinel_nmap_enabled and s.sentinel_nmap_target.strip()
        else ("on (no target)" if s.sentinel_nmap_enabled else "off"),
    )
    table.add_row(
        "Fallback if LLM billing/auth fails",
        "on" if s.sentinel_fallback_on_vendor_error else "off",
    )
    targets_hint = (s.sentinel_probe_tcp_targets or "").strip()
    table.add_row(
        "Extra TCP probe targets",
        (targets_hint[:48] + "…") if len(targets_hint) > 48 else (targets_hint or "—"),
    )
    table.add_row("nmap profile", (s.sentinel_nmap_profile or "fast").strip().lower())
    table.add_row(
        "ClamAV file scan",
        "on"
        if s.sentinel_clamav_enabled
        else "off",
    )
    table.add_row("ClamAV mode", (s.sentinel_clamav_mode or "auto").strip().lower())
    table.add_row(
        "YARA scan",
        "on" if s.sentinel_yara_enabled else "off",
    )
    table.add_row("Session memory (SQLite)", "on" if s.sentinel_session_memory_enabled else "off")

    db_path = resolved_db_path(s, ensure_parent=False)
    table.add_row(
        "Local DB",
        str(db_path) if db_path else "disabled (SENTINEL_DB_ENABLED=false)",
    )
    table.add_row(
        "SQLite Sentinel-X schema",
        read_sentinel_schema_version(s) or "—",
    )

    if llm_is_configured():
        cfg = resolve_active_llm_config()
        table.add_row("Active provider", cfg.provider.value)
        table.add_row("Analyst model", cfg.model)
        table.add_row("Chat model", cfg.chat_model)
        table.add_row("LLM status", "[ok]configured[/ok]")
    else:
        table.add_row("LLM status", "[warn]no API key / wizard profile[/warn]")
        if s.sentinel_heuristic_fallback or s.sentinel_offline:
            table.add_row(
                "Offline analyze",
                "[ok]`sentinel-x analyze` uses heuristics[/ok]",
            )
        else:
            table.add_row(
                "Offline analyze",
                "[err]disabled — set SENTINEL_HEURISTIC_FALLBACK=true or configure an LLM[/err]",
            )

    console.print(table)
    console.print()

    if not llm_is_configured() and not s.sentinel_heuristic_fallback and not s.sentinel_offline:
        console.print("[err]Fix: `sentinel-x configure` or enable heuristic fallback.[/err]")
        raise typer.Exit(1)

    if s.sentinel_session_memory_enabled and not s.sentinel_db_enabled:
        console.print(
            "[warn]Session memory needs SENTINEL_DB_ENABLED=true (same SQLite file as history).[/warn]"
        )

    if not llm_is_configured():
        console.print("[muted]Tip: `sentinel-x configure` unlocks full LangGraph reasoning and chat.[/muted]")
    else:
        console.print("[ok]Ready for analyze / chat / serve.[/ok]")


@app.command("history")
def cmd_history(
    limit: Annotated[int, typer.Option("--limit", "-n", help="Max rows to show.")] = 15,
    json_out: Annotated[bool, typer.Option("--json", help="Print JSON rows to stdout.")] = False,
) -> None:
    """List recent saved analyses — use `inspect <id>` for full report + stored context."""
    settings = get_settings()
    rows = list_recent_analyses(settings, limit=limit)
    if json_out:
        typer.echo(json.dumps(rows, indent=2, default=str))
        return
    if not settings.sentinel_db_enabled:
        console.print("[warn]Database logging is off (SENTINEL_DB_ENABLED=false).[/warn]")
        raise typer.Exit(0)
    if not rows:
        p = resolved_db_path(settings, ensure_parent=False)
        console.print(
            "[muted]No rows yet. Run `sentinel-x analyze \"…\"` — store:[/muted] "
            + (str(p) if p else "(disabled)")
        )
        return
    table = Table(title="Recent analyses", border_style="cyan")
    table.add_column("run_id", justify="right", style="brand")
    table.add_column("when", style="muted")
    table.add_column("mode")
    table.add_column("risk")
    table.add_column("session", overflow="ellipsis", max_width=14)
    table.add_column("query", overflow="ellipsis", max_width=36)
    for r in rows:
        sess = r.get("session_id") or ""
        table.add_row(
            str(r["id"]),
            str(r["created_at"])[:19].replace("T", " "),
            str(r["mode"]),
            str(r["risk"]),
            sess or "—",
            str(r["query"]).replace("\n", " ")[:200],
        )
    console.print(table)
    console.print(
        "[muted]Tip: **run_id** → `sentinel-x inspect <run_id>` · **session** → `sentinel-x sessions --show <id>` "
        "(set via Analyze session field or `--session`)[/muted]"
    )


@app.command("inspect")
def cmd_inspect(
    run_id: Annotated[int, typer.Argument(help="Row id from the first column of `sentinel-x history`.")],
    json_out: Annotated[bool, typer.Option("--json", help="Machine-readable record (stdout only).")] = False,
    include_snapshot: Annotated[
        bool,
        typer.Option(
            "--snapshot/--no-snapshot",
            help="Include parsed network/host context JSON saved with the run.",
        ),
    ] = True,
    plain: Annotated[bool, typer.Option("--plain", help="Plain analysis text (no Markdown).")] = False,
) -> None:
    """Show one saved analysis: full narrative + optional stored context blob from SQLite."""
    settings = get_settings()
    if not settings.sentinel_db_enabled:
        console.print("[warn]Database logging is off (SENTINEL_DB_ENABLED=false).[/warn]")
        raise typer.Exit(1)

    row = fetch_analysis_run(settings, run_id)
    if row is None:
        console.print(f"[err]No analysis run with id={run_id}. Try `sentinel-x history`.[/err]")
        raise typer.Exit(1)

    if json_out:
        payload = {
            "id": row["id"],
            "session_id": row.get("session_id"),
            "created_at": row["created_at"],
            "mode": row["mode"],
            "query": row["query"],
            "risk": row["risk"],
            "analysis": row["analysis"],
        }
        if include_snapshot:
            payload["network_context"] = row.get("network_context")
        typer.echo(json.dumps(payload, indent=2, default=str))
        return

    print_banner()
    meta = Table(show_header=False, border_style="cyan", title=f"Saved analysis #{row['id']}")
    meta.add_column("k", style="muted")
    meta.add_column("v")
    meta.add_row("Run ID", str(row["id"]))
    meta.add_row("Session ID", str(row.get("session_id") or "—"))
    meta.add_row("When", str(row["created_at"]))
    meta.add_row("Mode", str(row["mode"]))
    meta.add_row("Risk", str(row["risk"]))
    meta.add_row("Query", str(row["query"]).replace("\n", " ")[:500])
    console.print(meta)
    console.print()

    print_analysis_report(
        str(row["analysis"]),
        [],
        str(row["risk"]),
        mode=str(row["mode"]),
        plain=plain,
    )

    if include_snapshot and row.get("network_context") is not None:
        console.rule("[accent]Stored context[/accent] (network + host posture as saved)", style="cyan")
        snap_json = json.dumps(row["network_context"], indent=2, default=str)
        console.print(Syntax(snap_json, "json", theme="monokai", word_wrap=True))


@app.command("sessions")
def cmd_sessions(
    show: Annotated[
        str | None,
        typer.Option(
            "--show",
            "-s",
            help="Print all stored turns for this session id (same id as `analyze --session`).",
        ),
    ] = None,
    limit: Annotated[int, typer.Option("--limit", "-n", help="Max sessions or turns to load.")] = 30,
    json_out: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List conversation/analysis sessions stored for `--session` recall, or print one session's turns."""
    settings = get_settings()
    if not settings.sentinel_db_enabled:
        console.print("[warn]Database disabled — enable SENTINEL_DB_ENABLED to store sessions.[/warn]")
        raise typer.Exit(1)
    if not settings.sentinel_session_memory_enabled:
        console.print("[warn]Session memory is off (SENTINEL_SESSION_MEMORY_ENABLED=false).[/warn]")
        raise typer.Exit(1)

    if show:
        sid = normalize_session_id(show)
        if not sid:
            console.print("[err]Invalid session id (use letters, digits, dot, underscore, hyphen).[/err]")
            raise typer.Exit(1)
        turns = fetch_session_turns_rows(settings, sid, limit=limit)
        if json_out:
            typer.echo(json.dumps({"session_id": sid, "turns": turns}, indent=2, default=str))
            return
        if not turns:
            console.print(f"[muted]No turns stored for session `{sid}`.[/muted]")
            return
        print_banner()
        console.print(f"[accent]Session[/accent] [brand]{sid}[/brand] — {len(turns)} turn(s)\n")
        for t in turns:
            console.print(
                f"[muted]{str(t['created_at'])[:19].replace('T', ' ')}[/muted] "
                f"[brand]{t['kind']}[/brand] / [warn]{t['risk']}[/warn]"
            )
            console.print(f"  Q: {str(t['query']).replace(chr(10), ' ')[:400]}")
            if t.get("actions"):
                console.print(f"  Actions: {'; '.join(str(a) for a in t['actions'][:8])}")
            ex = str(t.get("excerpt") or "").strip()
            if ex:
                console.print("[muted]Excerpt[/muted]")
                console.print(ex[:4000])
            console.print()
        return

    overview = list_sessions_overview(settings, limit=limit)
    if json_out:
        typer.echo(json.dumps(overview, indent=2, default=str))
        return
    if not overview:
        p = resolved_db_path(settings, ensure_parent=False)
        console.print(
            "[muted]No sessions yet. Use `sentinel-x analyze \"…\" --session mycase` or "
            "`sentinel-x chat --session mycase`. DB:[/muted] "
            + (str(p) if p else "")
        )
        return
    table = Table(title="Stored sessions (--session)", border_style="cyan")
    table.add_column("session_id", style="brand")
    table.add_column("last_at", style="muted")
    table.add_column("turns", justify="right")
    for r in overview:
        table.add_row(str(r["session_id"]), str(r["last_at"])[:19].replace("T", " "), str(r["turn_count"]))
    console.print(table)
    console.print("[muted]Tip: `sentinel-x sessions --show <session_id>`[/muted]")


@app.command("analyze")
def cmd_analyze(
    query: Annotated[str, typer.Argument(help="Natural-language security scenario or IOC context.")],
    json_out: Annotated[bool, typer.Option("--json", help="Print machine-readable JSON to stdout.")] = False,
    plain: Annotated[bool, typer.Option("--plain", help="Plain text report (skip Markdown rendering).")] = False,
    public_ip: Annotated[
        str | None,
        typer.Option("--public-ip", help="Override observed public IP for enrichment."),
    ] = None,
    skip_enrichment: Annotated[
        bool,
        typer.Option(
            "--skip-enrichment",
            help="Do not call ipwho.is (still probes egress via ipify unless --offline-network).",
        ),
    ] = False,
    offline_network: Annotated[
        bool,
        typer.Option(
            "--offline-network",
            help="No external network calls for IP discovery or enrichment (privacy / air-gap).",
        ),
    ] = False,
    no_local_scan: Annotated[
        bool,
        typer.Option(
            "--no-local-scan",
            help="Skip local psutil posture and probe_scan for this run (narrative-only context).",
        ),
    ] = False,
    session: Annotated[
        str | None,
        typer.Option(
            "--session",
            "-s",
            help="Session id for recall across analyze/chat (alphanumeric, dot, underscore, hyphen). Needs DB enabled.",
        ),
    ] = None,
) -> None:
    """Run the analyst pipeline (LangGraph + LLM, or offline heuristics when no key / offline mode)."""

    async def _run() -> dict[str, Any]:
        settings = get_settings()
        snapshot = await build_cli_network_snapshot(
            settings,
            public_ip_override=public_ip,
            skip_public_lookup=skip_enrichment or offline_network,
            offline_network=offline_network,
            include_local_host_scan=not no_local_scan,
        )
        return await run_analysis(query, snapshot, session_id=session)

    try:
        # Spinner renders to the console stdout — avoid breaking `--json` pipelines.
        if json_out:
            out = asyncio.run(_run())
        else:
            with status_spinner("Running host/network probes + multi-agent analysis…"):
                out = asyncio.run(_run())
    except RuntimeError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    except Exception as exc:
        log.exception("analyze failed")
        typer.secho(f"Analysis failed: {exc}", fg=typer.colors.RED, err=True)
        detail = str(exc).strip()
        if classify_vendor_failure(exc):
            print_markdown(format_vendor_api_error_markdown(exc))
        elif isinstance(exc, psutil.AccessDenied) or looks_like_psutil_pid_only_error(detail):
            typer.secho(
                psutil_network_table_denied_markdown().replace("**", "").replace("`", ""),
                fg=typer.colors.YELLOW,
                err=True,
            )
        raise typer.Exit(2) from exc

    if json_out:
        nc = out.get("network_context") or {}
        probe = nc.get("probe_scan") if isinstance(nc, dict) else None
        mw = nc.get("malware_scan") if isinstance(nc, dict) else None
        yr = nc.get("yara_scan") if isinstance(nc, dict) else None
        payload = {
            "analysis": out["analysis"],
            "risk": out["risk"],
            "actions": out["actions"],
            "probe_scan": probe if isinstance(probe, dict) else None,
            "malware_scan": mw if isinstance(mw, dict) else None,
            "yara_scan": yr if isinstance(yr, dict) else None,
            "network_context": out["network_context"],
            "mode": out.get("mode"),
        }
        typer.echo(json.dumps(payload, indent=2, default=str))
        return

    print_banner()
    nc = out.get("network_context") or {}
    probe = nc.get("probe_scan") if isinstance(nc, dict) else None
    mw = nc.get("malware_scan") if isinstance(nc, dict) else None
    yr = nc.get("yara_scan") if isinstance(nc, dict) else None
    probe_md = format_probe_scan_markdown(probe if isinstance(probe, dict) else None)
    mw_md = format_malware_scan_markdown(mw if isinstance(mw, dict) else None)
    yr_md = format_yara_scan_markdown(yr if isinstance(yr, dict) else None)
    if probe_md.strip():
        print_markdown(probe_md)
        console.print()
    if mw_md.strip():
        print_markdown(mw_md)
        console.print()
    if yr_md.strip():
        print_markdown(yr_md)
        console.print()

    print_analysis_report(
        out["analysis"],
        out["actions"],
        out["risk"],
        mode=out.get("mode"),
        plain=plain,
    )


def _snapshot_kwargs(
    public_ip: str | None,
    skip_enrichment: bool,
    offline_network: bool,
) -> dict[str, Any]:
    settings = get_settings()
    return {
        "settings": settings,
        "public_ip_override": public_ip,
        "skip_public_lookup": skip_enrichment or offline_network,
        "offline_network": offline_network,
    }


@app.command("chat")
def cmd_chat(
    message: Annotated[str | None, typer.Argument(help="Single message (omit for interactive REPL).")] = None,
    plain: Annotated[bool, typer.Option("--plain", help="Plain text replies (skip Markdown).")] = False,
    stream: Annotated[
        bool,
        typer.Option("--stream", help="Stream tokens to stdout (chat only; implies plain rendering)."),
    ] = False,
    session: Annotated[
        str | None,
        typer.Option("--session", "-s", help="Recall prior turns from SQLite when DB + session memory enabled."),
    ] = None,
    public_ip: Annotated[str | None, typer.Option("--public-ip")] = None,
    skip_enrichment: Annotated[bool, typer.Option("--skip-enrichment")] = False,
    offline_network: Annotated[bool, typer.Option("--offline-network")] = False,
) -> None:
    """Cybersecurity chat (same active LLM as HTTP API). Offline copy when no API key."""
    kw = _snapshot_kwargs(public_ip, skip_enrichment, offline_network)

    async def _snapshot() -> dict[str, Any]:
        return await build_cli_network_snapshot(**kw)

    if message:

        async def _single() -> str:
            snap = await _snapshot()
            return await run_chat_turn(
                message,
                history=[],
                network_snapshot=snap,
                session_id=session,
            )

        async def _single_stream() -> None:
            snap = await _snapshot()
            async for chunk in run_chat_turn_stream(
                message,
                history=[],
                network_snapshot=snap,
                session_id=session,
            ):
                sys.stdout.write(chunk)
            sys.stdout.flush()
            sys.stdout.write("\n")

        try:
            if stream:
                asyncio.run(_single_stream())
            else:
                reply = asyncio.run(_single())
                if plain:
                    typer.echo(reply)
                else:
                    print_markdown(reply)
        except RuntimeError as exc:
            typer.secho(str(exc), fg=typer.colors.RED, err=True)
            raise typer.Exit(1) from exc
        except Exception as exc:
            log.exception("chat failed")
            typer.secho(str(exc), fg=typer.colors.RED, err=True)
            raise typer.Exit(2) from exc
        return

    console.print("[accent]Sentinel-X chat[/accent] — type /exit or Ctrl-D to quit.\n")

    async def _repl() -> None:
        try:
            snap = await _snapshot()
        except Exception as exc:
            console.print(f"[warn]Network context failed ({exc}); continuing offline-network style.[/warn]")
            snap = await build_cli_network_snapshot(
                get_settings(),
                public_ip_override=public_ip,
                skip_public_lookup=True,
                offline_network=True,
            )

        history: list[tuple[str, str]] = []
        while True:
            try:
                line = console.input("[brand]you>[/brand] ").strip()
            except (EOFError, KeyboardInterrupt):
                console.print("")
                break
            if not line:
                continue
            if line in ("/exit", "/quit"):
                break
            try:
                if stream:
                    console.print("[accent]assistant[/accent] ", end="")
                    parts: list[str] = []
                    async for chunk in run_chat_turn_stream(
                        line,
                        history=history,
                        network_snapshot=snap,
                        session_id=session,
                    ):
                        parts.append(chunk)
                        sys.stdout.write(chunk)
                    sys.stdout.flush()
                    reply = "".join(parts)
                    console.print("")
                else:
                    reply = await run_chat_turn(
                        line,
                        history=history,
                        network_snapshot=snap,
                        session_id=session,
                    )
            except Exception as exc:
                console.print(f"[err]Error: {exc}[/err]")
                continue
            history.append(("user", line))
            history.append(("assistant", reply))
            if not stream:
                if plain:
                    console.print(reply)
                else:
                    print_markdown(reply)
            console.print("")

    try:
        asyncio.run(_repl())
    except RuntimeError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc


@app.command("serve")
def cmd_serve(
    host: Annotated[str, typer.Option("--host", "-h", help="Bind address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", "-p", help="HTTP port.")] = 8000,
) -> None:
    """Run the optional HTTP API (requires pip install 'sentinel-x-ai[web]')."""
    try:
        import uvicorn
    except ImportError:
        typer.secho(
            "Web extras not installed. Run: pip install 'sentinel-x-ai[web]'",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(1) from exc
    typer.echo(f"HTTP API on http://{host}:{port} — POST /analyze, POST /chat")
    uvicorn.run("app.main:app", host=host, port=port, factory=False)


def main() -> None:
    app()


if __name__ == "__main__":
    main()

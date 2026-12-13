"""
Sentinel-X full-screen Textual interface — sidebar navigation + task panes.
"""

from __future__ import annotations

import asyncio
import threading
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Literal, cast

from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    ContentSwitcher,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    LoadingIndicator,
    Markdown,
    OptionList,
    Pretty,
    Select,
    Static,
    Switch,
)
from textual.widgets.option_list import Option

import psutil

from app.configure_common import PROVIDER_DEFAULTS
from app.config import Settings, get_settings
from app.llm.active_llm import clear_active_llm_cache, llm_is_configured, resolve_active_llm_config
from app.llm.vendor_errors import classify_vendor_failure, format_vendor_api_error_markdown
from app.pipeline import run_analysis
from app.services.cli_network import build_cli_network_snapshot
from app.services.probe_scan import format_probe_scan_markdown
from app.services.malware_scan import format_malware_scan_markdown
from app.services.yara_scan import format_yara_scan_markdown
from app.logging_config import get_logger
from app.platform_compat import looks_like_psutil_pid_only_error, psutil_network_table_denied_markdown
from app.storage.sqlite_store import (
    fetch_analysis_run,
    fetch_session_turns_rows,
    list_recent_analyses,
    list_sessions_overview,
    normalize_session_id,
    read_sentinel_schema_version,
    resolved_db_path,
)
from app.user_config_store import UserLLMConfig, config_path, save_user_llm_config

ProviderLiteral = Literal["anthropic", "openai", "deepseek"]

log = get_logger("sentinel.tui")


def _pkg_version() -> str:
    try:
        return version("sentinel-x-ai")
    except PackageNotFoundError:
        return "dev"


def _doctor_markdown(settings: Settings) -> str:
    lines = [
        "# Status",
        "",
        f"- **Package:** `{_pkg_version()}`",
        f"- **Public IP lookup:** {'on' if settings.public_ip_lookup_enabled else 'off'}",
        f"- **Forced offline:** {'yes' if settings.sentinel_offline else 'no'}",
        f"- **Heuristic fallback:** {'yes' if settings.sentinel_heuristic_fallback else 'no'}",
        f"- **Host posture (psutil):** {'on' if settings.sentinel_host_scan_enabled else 'off'}",
        f"- **Probe scan (ports/interfaces/listeners):** {'on' if settings.sentinel_probe_scan_enabled else 'off'}",
        f"- **nmap add-on:** {'on' if settings.sentinel_nmap_enabled else 'off'}",
        f"- **LLM fail → heuristic fallback:** {'on' if settings.sentinel_fallback_on_vendor_error else 'off'}",
        f"- **Extra TCP targets:** `{settings.sentinel_probe_tcp_targets[:40] + '…' if len(settings.sentinel_probe_tcp_targets) > 40 else (settings.sentinel_probe_tcp_targets or '—')}`",
        f"- **nmap profile:** `{settings.sentinel_nmap_profile}`",
        f"- **ClamAV mode:** `{settings.sentinel_clamav_mode}`",
        f"- **YARA scan:** {'on' if settings.sentinel_yara_enabled else 'off'}",
        f"- **Session memory:** {'on' if settings.sentinel_session_memory_enabled else 'off'}",
        f"- **SQLite:** `{resolved_db_path(settings, ensure_parent=False) or 'disabled'}`",
        f"- **SQLite Sentinel-X schema:** `{read_sentinel_schema_version(settings) or '—'}`",
        "",
    ]
    if llm_is_configured():
        cfg = resolve_active_llm_config()
        lines.extend(
            [
                "## LLM",
                "",
                f"- **Provider:** `{cfg.provider.value}`",
                f"- **Analyst model:** `{cfg.model}`",
                f"- **Chat model:** `{cfg.chat_model}`",
                "",
                "Ready for analyze / chat / HTTP serve.",
            ]
        )
    else:
        lines.extend(
            [
                "## LLM",
                "",
                "_No API key / wizard profile._",
                "",
                "Analyze can still run offline when heuristic fallback is enabled.",
                "Shell: `sentinel-x configure`",
                "",
            ]
        )
    return "\n".join(lines)


def _paths_markdown(settings: Settings) -> str:
    db = resolved_db_path(settings, ensure_parent=False)
    return "\n".join(
        [
            "# Paths",
            "",
            f"- **SQLite (history / sessions):** `{db or 'disabled'}`",
            f"- **LLM wizard file:** `{config_path()}`",
            "",
            "Set `SENTINEL_DB_PATH` to relocate the database.",
            "",
        ]
    )


def _provider_settings_markdown(settings: Settings) -> str:
    cfg_path = config_path()
    lines = [
        "# Provider & LLM setup",
        "",
        "## In this TUI",
        "",
        "Press **[Interactive setup…]** above — pick **Anthropic / OpenAI / DeepSeek**, enter your **API key** (masked), "
        "adjust models if needed, then **Save** (writes the same `config.json` as the CLI wizard).",
        "",
        "## From a terminal (same result)",
        "",
        "```bash",
        "sentinel-x configure",
        "sentinel-x configure show",
        "sentinel-x configure path",
        "```",
        "",
        f"Saved profile path: `{cfg_path}`",
        "",
        "### Environment overrides (optional)",
        "",
        "- `SENTINEL_PROVIDER` — `anthropic` | `openai` | `deepseek`",
        "- `SENTINEL_API_KEY` — when set, overrides file config for that process",
        "- Legacy `DEEPSEEK_*` vars still work",
        "",
        "## Current resolution (this process)",
        "",
    ]
    if llm_is_configured():
        try:
            cfg = resolve_active_llm_config()
            lines.extend(
                [
                    f"- **Active provider:** `{cfg.provider.value}`",
                    f"- **Analyst model:** `{cfg.model}`",
                    f"- **Chat model:** `{cfg.chat_model}`",
                    "",
                    "_Cloud LLM will be used for Analyze (unless offline / no-key fallback)._",
                ]
            )
        except Exception as exc:
            lines.extend(["_Error reading config:_ `" + str(exc)[:200] + "`", ""])
    else:
        lines.extend(
            [
                "_No LLM profile detected for this process._",
                "",
                "- Run **`sentinel-x configure`**, **or**",
                "- Set **`SENTINEL_*`** / **`DEEPSEEK_*`** env vars before `./start.sh`",
                "",
                f"If heuristic fallback is on (`SENTINEL_HEURISTIC_FALLBACK`, default **true**), **Analyze** still runs **offline** without a key.",
                "",
            ]
        )
    lines.extend(
        [
            "---",
            "",
            f"- **Forced offline:** `{'yes' if settings.sentinel_offline else 'no'}`",
            f"- **Heuristic fallback:** `{'yes' if settings.sentinel_heuristic_fallback else 'no'}`",
            "",
        ]
    )
    return "\n".join(lines)


ARCHITECTURE_MARKDOWN = """\
# How Sentinel-X is built

## Two analysis modes

1. **LLM mode** — LangGraph runs **AEGIS → ARGUS / NETRA / (optional VIRUS) → RISKOS → STRYX → final report**. Each specialist calls your configured vendor API (JSON or text) except deterministic fusion (**RISKOS**) and action shaping (**STRYX**).
2. **Offline mode** — Same graph shape *conceptually*, but specialists use **local heuristics** (keywords, IOC literals). No cloud API. Triggered when there is no API key and heuristic fallback is on, or when `SENTINEL_OFFLINE=true`.

## Agents (roles)

| Agent | Role |
|-------|------|
| **AEGIS** | Orchestrator: plan, malware routing, passes context downstream |
| **ARGUS** | Threat-intel style cues from your text (+ network/host JSON blob) |
| **NETRA** | Network narrative from text + egress / enrichment snapshot |
| **VIRUS** | Malware-oriented branch when AEGIS marks the query relevant |
| **RISKOS** | Fuses specialist signals → severity / disagreement |
| **STRYX** | Produces actionable bullet list from risk + context |

## Data you see in the UI

- **Network context** — Public IP metadata (and disclaimer), **not** remote enrichment acting as an unauthorized scanner.
- **Host posture** — Read-only **psutil** snapshot on *this* machine (memory, disks, socket summaries). Not a CVE sweep.
- **Probe scan** — Interfaces, listeners, localhost + optional **extra TCP targets**, optional **nmap** (`fast` / `service` / `vuln` profiles), optional **ClamAV** paths — all operator-configured.
- **History / Sessions** — Local **SQLite** on disk.

## Chat vs Analyze

- **Analyze** — Full structured pipeline → stored narrative + actions (+ DB row).
- **Chat** — Single-model assistant with system prompt + optional session recall text.

---

_Use **Provider — LLM** in the sidebar for setup steps (wizard runs in your terminal)._
"""


HELP_TEXT = """\
# Sentinel-X — keys & navigation

**Sidebar** — ↑ / ↓ move; the main panel follows the highlighted item.

| Key | Action |
|-----|--------|
| `q` | Quit |
| `Esc` | Close overlay / step back |
| `h` | This help overlay |

**Where things live**

- **Architecture — how it works** — LangGraph, agents, offline vs LLM.
- **Provider — LLM** — current vendor/models + how to run `sentinel-x configure`.
- **Sessions** — only fills after you use **`--session`** on analyze/chat (or session id in API).

**Tips**

- **Analyze** runs the same engine as CLI `sentinel-x analyze`.
- **Local host scan** switch (Analyze pane) — read-only posture + port/interface probes feed the agents; turn **off** if your OS denies socket enumeration (permissions / hardening) or you want narrative-only context (slider left / dim = off; green/right = on).
- **History** → column **run_id** = number for **Inspect**; **session** shows recall key if you set it on Analyze.
- **Inspect** → type that **run_id** (integer). **Sessions** → lists **session id** strings for `--session` / Analyze field.

Use **Provider — LLM** → **Interactive setup…** for provider + API key inside this UI. You can still use **`sentinel-x configure`** in a shell if you prefer.
"""


class ConfigureWizardScreen(ModalScreen[bool]):
    """Provider + API key + models; persisted via `save_user_llm_config`."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=True),
    ]

    DEFAULT_CSS = """
    ConfigureWizardScreen > VerticalScroll {
        width: 82;
        max-height: 92%;
        background: #161b22;
        border: thick #3fb950;
        padding: 1 2;
    }
    ConfigureWizardScreen Horizontal.wiz-actions {
        margin-top: 1;
        height: auto;
    }
    ConfigureWizardScreen .wiz-adv-label {
        width: 18;
    }
    ConfigureWizardScreen .wiz-adv-row {
        height: auto;
        margin-bottom: 1;
    }
    """

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Static(
                "[bold green]LLM setup[/bold green] — provider, API key, models · Esc = cancel",
                classes="pane-title",
            )
            yield Label("Provider")
            yield Select(
                (
                    ("Anthropic — Claude", "anthropic"),
                    ("OpenAI — GPT", "openai"),
                    ("DeepSeek", "deepseek"),
                ),
                value="deepseek",
                allow_blank=False,
                id="wiz-prov",
            )
            yield Static("", id="wiz-hint")
            yield Label("API key")
            yield Input(
                password=True,
                placeholder="Paste key — characters stay hidden",
                id="wiz-key",
            )
            yield Label("Analyst model (LangGraph)")
            yield Input(id="wiz-model")
            yield Label("Chat model")
            yield Input(id="wiz-chat")
            yield Checkbox("Custom API base URL", id="wiz-cbase")
            yield Input(placeholder="https://…", id="wiz-base", disabled=True)
            yield Checkbox("Advanced: timeout / max tokens / temperature", id="wiz-adv")
            with Vertical(id="wiz-adv-box"):
                yield Horizontal(
                    Label("Timeout (s)", classes="wiz-adv-label"),
                    Input(value="120", id="wiz-to"),
                    classes="wiz-adv-row",
                )
                yield Horizontal(
                    Label("Max tokens", classes="wiz-adv-label"),
                    Input(value="4096", id="wiz-mt"),
                    classes="wiz-adv-row",
                )
                yield Horizontal(
                    Label("Temperature", classes="wiz-adv-label"),
                    Input(value="0.2", id="wiz-temp"),
                    classes="wiz-adv-row",
                )
            yield Horizontal(
                Button("Save", variant="success", id="wiz-save"),
                Button("Cancel", variant="default", id="wiz-cancel"),
                classes="wiz-actions",
            )

    def on_mount(self) -> None:
        self.query_one("#wiz-adv-box", Vertical).display = False
        self._apply_provider_defaults("deepseek")
        self.query_one("#wiz-prov", Select).focus()

    def _apply_provider_defaults(self, pid: str) -> None:
        d = PROVIDER_DEFAULTS.get(pid, PROVIDER_DEFAULTS["deepseek"])
        self.query_one("#wiz-model", Input).value = d["model"]
        self.query_one("#wiz-chat", Input).value = d["chat_model"]
        if not self.query_one("#wiz-cbase", Checkbox).value:
            self.query_one("#wiz-base", Input).value = d.get("api_base") or ""
        hint = d.get("hint", "")
        self.query_one("#wiz-hint", Static).update(f"[dim]{hint}[/dim]")

    @on(Select.Changed, "#wiz-prov")
    def provider_changed(self, event: Select.Changed) -> None:
        val = event.value
        if isinstance(val, str) and val in PROVIDER_DEFAULTS:
            self._apply_provider_defaults(val)

    @on(Checkbox.Changed, "#wiz-cbase")
    def toggle_custom_base(self, event: Checkbox.Changed) -> None:
        inp = self.query_one("#wiz-base", Input)
        inp.disabled = not event.value
        if not event.value:
            prov = self.query_one("#wiz-prov", Select).value
            if isinstance(prov, str) and prov in PROVIDER_DEFAULTS:
                inp.value = PROVIDER_DEFAULTS[prov].get("api_base") or ""

    @on(Checkbox.Changed, "#wiz-adv")
    def toggle_advanced(self, event: Checkbox.Changed) -> None:
        self.query_one("#wiz-adv-box", Vertical).display = bool(event.value)

    def action_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#wiz-cancel")
    def cancel_btn(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#wiz-save")
    def save_btn(self) -> None:
        raw_prov = self.query_one("#wiz-prov", Select).value
        if not isinstance(raw_prov, str) or raw_prov not in PROVIDER_DEFAULTS:
            self.notify("Select a provider", severity="warning")
            return
        pid = cast(ProviderLiteral, raw_prov)
        api_key = self.query_one("#wiz-key", Input).value.strip()
        if not api_key:
            self.notify("API key is required", severity="warning")
            return
        model = self.query_one("#wiz-model", Input).value.strip()
        chat_model = self.query_one("#wiz-chat", Input).value.strip()
        if not model or not chat_model:
            self.notify("Model fields cannot be empty", severity="warning")
            return

        api_base: str | None = None
        if self.query_one("#wiz-cbase", Checkbox).value:
            base = self.query_one("#wiz-base", Input).value.strip()
            api_base = base or None

        timeout_seconds = 120.0
        max_tokens = 4096
        temperature = 0.2
        if self.query_one("#wiz-adv", Checkbox).value:
            try:
                timeout_seconds = float(self.query_one("#wiz-to", Input).value.strip() or "120")
                max_tokens = int(self.query_one("#wiz-mt", Input).value.strip() or "4096")
                temperature = float(self.query_one("#wiz-temp", Input).value.strip() or "0.2")
            except ValueError:
                self.notify("Invalid timeout / max_tokens / temperature", severity="error")
                return

        cfg = UserLLMConfig(
            provider=pid,
            api_key=api_key,
            api_base=api_base,
            model=model,
            chat_model=chat_model,
            timeout_seconds=timeout_seconds,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        path = save_user_llm_config(cfg)
        clear_active_llm_cache()
        get_settings.cache_clear()
        self.notify(f"Saved → {path}", severity="information", timeout=8)
        self.dismiss(True)


class HelpModal(ModalScreen[None]):
    BINDINGS = [
        Binding("escape", "dismiss", "Close", show=True),
    ]

    def compose(self) -> ComposeResult:
        with Vertical():
            with VerticalScroll():
                yield Markdown(HELP_TEXT)
            yield Button("Close (Esc)", variant="primary", id="help-close-btn")

    def on_mount(self) -> None:
        self.query_one(Button).focus()

    def action_dismiss(self) -> None:
        self.dismiss()

    @on(Button.Pressed, "#help-close-btn")
    def close_btn(self) -> None:
        self.dismiss()


class WelcomePane(VerticalScroll):
    """Home / overview."""

    def compose(self) -> ComposeResult:
        yield Markdown(
            "\n".join(
                [
                    "# Sentinel-X",
                    "",
                    "_Local multi-agent security assistant — AEGIS, ARGUS, NETRA, VIRUS, RISKOS, STRYX._",
                    "",
                    "## Navigate",
                    "",
                    "Use the **menu on the left** (↑↓ + Enter). Every major CLI feature has a home here.",
                    "",
                    "| Area | What it does |",
                    "|------|----------------|",
                    "| Home | This overview |",
                    "| Architecture | LangGraph, agents, offline vs LLM |",
                    "| Provider — LLM | Anthropic / OpenAI / DeepSeek setup (wizard in terminal) |",
                    "| History | SQLite runs — preview & open full report |",
                    "| Inspect | Jump to a run id |",
                    "| Sessions | Recall audit — needs `--session` on analyze/chat |",
                    "| Analyze | Run the pipeline from the UI |",
                    "| Doctor | Config / readiness snapshot |",
                    "| Paths | Database & config file locations |",
                    "| Help | Keys & tips |",
                    "",
                    "Press **`h`** anytime for the help overlay.",
                    "",
                ]
            )
        )


class HistoryPane(Vertical):
    """Browse analysis_runs."""

    selected_run_id: int | None = None

    def compose(self) -> ComposeResult:
        yield Static("[bold cyan]History[/bold cyan] — saved analyses  ·  ↑↓ row = live preview", classes="pane-title")
        yield DataTable(cursor_type="row", zebra_stripes=True, id="hist-table")
        yield Horizontal(
            Button("Refresh", variant="default", id="hist-refresh"),
            Button("Open full report", variant="primary", id="hist-open"),
            classes="toolbar",
        )
        yield Markdown("_Select a row for a short preview._", id="hist-preview")

    def on_mount(self) -> None:
        self.refresh_table()

    def refresh_table(self) -> None:
        table = self.query_one(DataTable)
        table.clear(columns=True)
        table.add_columns("run_id", "when", "mode", "risk", "session", "query")
        settings = get_settings()
        if not settings.sentinel_db_enabled:
            self.query_one("#hist-preview", Markdown).update("_Database disabled — enable `SENTINEL_DB_ENABLED`._")
            return
        for row in list_recent_analyses(settings, limit=150):
            rid = str(row["id"])
            ts = str(row["created_at"])[:19].replace("T", " ")
            sess = row.get("session_id") or ""
            sess_cell = (sess[:20] + "…") if len(sess) > 21 else (sess or "—")
            q = str(row["query"]).replace("\n", " ")[:56]
            table.add_row(rid, ts, row["mode"], row["risk"], sess_cell, q, key=rid)
        self.selected_run_id = None
        self.query_one("#hist-preview", Markdown).update("_Select a row._")

    @on(Button.Pressed, "#hist-refresh")
    def on_refresh(self) -> None:
        self.refresh_table()
        self.notify("History refreshed")

    @on(DataTable.RowHighlighted, "#hist-table")
    def on_row(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is None:
            return
        try:
            run_id = int(event.row_key.value)
        except ValueError:
            return
        self.selected_run_id = run_id
        settings = get_settings()
        full = fetch_analysis_run(settings, run_id)
        if not full:
            self.query_one("#hist-preview", Markdown).update("_Run not found._")
            return
        snippet = str(full.get("analysis") or "")[:1200]
        sid = full.get("session_id")
        sid_note = f" · session `{sid}`" if sid else ""
        self.query_one("#hist-preview", Markdown).update(
            f"**Run ID `{run_id}`** (use in Inspect){sid_note} · {full.get('risk')} · `{full.get('mode')}`\n\n"
            f"{snippet}\n\n_Open full report_ for stored JSON context."
        )

    @on(Button.Pressed, "#hist-open")
    def on_open(self) -> None:
        if self.selected_run_id is None:
            self.notify("Select a row first", severity="warning")
            return
        self.app.push_screen(InspectScreen(self.selected_run_id))


class InspectScreen(ModalScreen[None]):
    """Full-screen modal for one analysis."""

    BINDINGS = [Binding("escape", "dismiss", "Close")]

    DEFAULT_CSS = """
    InspectScreen > Vertical {
        width: 96%;
        height: 96%;
        background: #161b22;
        border: thick #58a6ff;
        padding: 1 2;
    }
    InspectScreen Markdown {
        height: 18;
        border: tall #2389da;
        padding: 1;
        margin: 1 0;
    }
    InspectScreen Pretty {
        height: 14;
        border: solid #30363d;
        padding: 1;
    }
    """

    def __init__(self, run_id: int) -> None:
        super().__init__()
        self.run_id = run_id

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Horizontal(
                Static("[bold cyan]Saved analysis[/bold cyan]  ·  Esc = close"),
                Button("Close", variant="error", id="inspect-close"),
            )
            yield Markdown(id="inspect-md")
            yield Static("[dim]Stored context (network + host posture)[/dim]")
            yield Pretty({}, id="inspect-pretty")

    def on_mount(self) -> None:
        settings = get_settings()
        row = fetch_analysis_run(settings, self.run_id)
        md = self.query_one("#inspect-md", Markdown)
        pretty = self.query_one("#inspect-pretty", Pretty)
        if not row:
            md.update("_Not found._")
            pretty.update({})
            return
        sid = row.get("session_id")
        sid_line = (
            f"**Session ID** (Sessions pane / recall): `{sid}`"
            if sid
            else "**Session ID:** _none — enter one on Analyze before running to tie turns together_"
        )
        meta = (
            f"**Run ID** (Inspect pane / CLI `inspect`): `{row['id']}`  ·  {sid_line}\n\n"
            f"**When:** `{row['created_at']}`  ·  **Mode:** `{row['mode']}`  ·  **Risk:** `{row['risk']}`\n\n"
            f"**Query:** {row['query'][:800]}\n\n---\n\n"
        )
        md.update(meta + str(row.get("analysis") or ""))
        pretty.update(row.get("network_context") or {})

    def action_dismiss(self) -> None:
        self.dismiss()

    @on(Button.Pressed, "#inspect-close")
    def close(self) -> None:
        self.dismiss()


class InspectPane(VerticalScroll):
    """Direct id lookup."""

    def compose(self) -> ComposeResult:
        yield Static("[bold cyan]Inspect[/bold cyan] — open by numeric id", classes="pane-title")
        yield Horizontal(
            Input(placeholder="Run ID — first column in History", id="inspect-input"),
            Button("Load", variant="primary", id="inspect-load"),
            classes="toolbar",
        )
        yield Static(
            "[dim]Numeric **run_id** only. Session labels live under Sessions (same id as Analyze → Session id).[/dim]"
        )

    @on(Button.Pressed, "#inspect-load")
    def load(self) -> None:
        raw = self.query_one("#inspect-input", Input).value.strip()
        if not raw.isdigit():
            self.notify("Enter a numeric run id", severity="warning")
            return
        self.app.push_screen(InspectScreen(int(raw)))


class SessionsPane(Vertical):
    selected_session: str | None = None

    def compose(self) -> ComposeResult:
        yield Static("[bold cyan]Sessions[/bold cyan] — `--session` recall store", classes="pane-title")
        yield DataTable(cursor_type="row", zebra_stripes=True, id="sess-table")
        yield Horizontal(
            Button("Refresh", id="sess-refresh"),
            classes="toolbar",
        )
        yield Markdown(id="sess-detail")

    def on_mount(self) -> None:
        self.refresh_table()

    def refresh_table(self) -> None:
        table = self.query_one("#sess-table", DataTable)
        table.clear(columns=True)
        table.add_columns("session_id", "last_at", "turns")
        settings = get_settings()
        detail = self.query_one("#sess-detail", Markdown)
        if not settings.sentinel_db_enabled or not settings.sentinel_session_memory_enabled:
            detail.update("_Enable database + session memory in settings._")
            return
        overview = list_sessions_overview(settings, limit=80)
        if not overview:
            detail.update(
                "## No sessions yet\n\n"
                "Rows show up only after **Analyze** or **Chat** runs that use the **same session id**.\n\n"
                "- In this app: open **Analyze** and set **Session id** (e.g. `my-incident`).\n"
                "- From a terminal: `sentinel-x analyze \"…\" --session my-incident`\n\n"
                "Requires **`SENTINEL_DB_ENABLED`** and **`SENTINEL_SESSION_MEMORY_ENABLED`** (defaults on)."
            )
            return
        for row in overview:
            sid = str(row["session_id"])
            ts = str(row["last_at"])[:19].replace("T", " ")
            table.add_row(sid, ts, str(row["turn_count"]), key=sid)
        detail.update("_Select a session row._")

    @on(Button.Pressed, "#sess-refresh")
    def refresh_btn(self) -> None:
        self.refresh_table()

    @on(DataTable.RowHighlighted, "#sess-table")
    def on_sess_row(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is None:
            return
        sid = event.row_key.value
        self.selected_session = sid
        settings = get_settings()
        turns = fetch_session_turns_rows(settings, sid, limit=80)
        lines = [f"# Session `{sid}`", "", f"_{len(turns)} turn(s)_", ""]
        for t in turns:
            lines.append(f"### {t['created_at'][:19]} · `{t['kind']}` · {t['risk']}")
            lines.append("")
            lines.append(f"**Q:** {str(t['query'])[:500]}")
            if t.get("actions"):
                lines.append("")
                lines.append("**Actions:** " + "; ".join(str(a) for a in t["actions"][:6]))
            ex = str(t.get("excerpt") or "").strip()
            if ex:
                lines.append("")
                lines.append(f"> {ex[:600]}")
            lines.append("")
        self.query_one("#sess-detail", Markdown).update("\n".join(lines))


class AnalyzePane(VerticalScroll):
    def compose(self) -> ComposeResult:
        yield Static("[bold cyan]Analyze[/bold cyan] — multi-agent pipeline", classes="pane-title")
        yield Label("Scenario / IOC narrative")
        yield Input(placeholder="e.g. Suspicious PowerShell base64 on host …", id="analyze-query")
        yield Label("Session id (optional)")
        yield Input(placeholder="incident-handle — stored for recall", id="analyze-session")
        yield Static(
            "[dim]**Run ID** is assigned by SQLite (see History column **run_id** → Inspect). "
            "**Session id** groups recall turns under Sessions — optional but must match across runs.[/dim]"
        )
        yield Static(
            "[dim]Switches: **on** = green slider right · **off** = dim / left. "
            "Local scan gates posture, probes, ClamAV, and YARA for this run.[/dim]"
        )
        yield Vertical(
            Horizontal(
                Label("Offline network (no ipify/ipwho)"),
                Switch(id="analyze-off", value=False),
                classes="analyze-switch-row",
            ),
            Horizontal(
                Label("Skip enrichment only (no ipwho)"),
                Switch(id="analyze-skip", value=False),
                classes="analyze-switch-row",
            ),
            Horizontal(
                Label("Local host scan (posture + probes)"),
                Switch(id="analyze-local", value=True),
                classes="analyze-switch-row",
            ),
            id="analyze-options",
        )
        yield Horizontal(
            Button("Run analysis", variant="success", id="analyze-run"),
            LoadingIndicator(id="analyze-spin"),
            classes="toolbar",
        )
        yield Markdown(id="analyze-result")

    def on_mount(self) -> None:
        self.query_one("#analyze-spin", LoadingIndicator).display = False

    @on(Button.Pressed, "#analyze-run")
    def run_analysis_click(self) -> None:
        q = self.query_one("#analyze-query", Input).value.strip()
        if len(q) < 3:
            self.notify("Describe the scenario (at least a few characters)", severity="warning")
            return
        sess_raw = self.query_one("#analyze-session", Input).value.strip()
        sid = normalize_session_id(sess_raw) if sess_raw else None
        if sess_raw and sid is None:
            self.notify("Session id: letters, digits, dot, underscore, hyphen only", severity="warning")
            return
        offline = self.query_one("#analyze-off", Switch).value
        skip = self.query_one("#analyze-skip", Switch).value
        local_scan = self.query_one("#analyze-local", Switch).value
        spin = self.query_one("#analyze-spin", LoadingIndicator)
        spin.display = True
        out_md = self.query_one("#analyze-result", Markdown)
        out_md.update("_Running probes (ports / listeners / optional ClamAV) + analysts…_")

        def job() -> None:
            async def main() -> dict[str, Any]:
                settings = get_settings()
                snap = await build_cli_network_snapshot(
                    settings,
                    public_ip_override=None,
                    skip_public_lookup=skip or offline,
                    offline_network=offline,
                    include_local_host_scan=local_scan,
                )
                return await run_analysis(q, snap, session_id=sid)

            try:
                out = asyncio.run(main())
            except Exception as exc:
                log.exception("TUI analyze failed")
                self.app.call_from_thread(self._fail, exc)
                return
            self.app.call_from_thread(self._ok, out)

        threading.Thread(target=job, daemon=True).start()

    def _fail(self, exc: BaseException) -> None:
        self.query_one("#analyze-spin", LoadingIndicator).display = False
        raw = str(exc).strip()
        label = type(exc).__name__
        if classify_vendor_failure(exc):
            body = format_vendor_api_error_markdown(exc)
        elif isinstance(exc, psutil.AccessDenied) or looks_like_psutil_pid_only_error(raw):
            body = psutil_network_table_denied_markdown()
        else:
            body = f"`{label}: {raw}`" if raw else f"`{label}`"
        self.query_one("#analyze-result", Markdown).update(f"## Error\n\n{body}")

    def _ok(self, out: dict[str, Any]) -> None:
        self.query_one("#analyze-spin", LoadingIndicator).display = False
        mode = out.get("mode", "")
        risk = out.get("risk", "")
        body = str(out.get("analysis") or "")
        acts = out.get("actions") or []
        act_lines = "\n".join(f"{i + 1}. {a}" for i, a in enumerate(acts)) if acts else "_See narrative._"
        nc = out.get("network_context") or {}
        hp = nc.get("host_posture") if isinstance(nc, dict) else None
        hp_head = ""
        if isinstance(hp, dict) and hp.get("reason") == "skipped_per_request":
            hp_head = "## Host posture\n\n_Skipped for this run._\n\n---\n\n"
        probe = nc.get("probe_scan") if isinstance(nc, dict) else None
        probe_md = format_probe_scan_markdown(probe if isinstance(probe, dict) else None)
        mw = nc.get("malware_scan") if isinstance(nc, dict) else None
        mw_md = format_malware_scan_markdown(mw if isinstance(mw, dict) else None)
        yr = nc.get("yara_scan") if isinstance(nc, dict) else None
        yr_md = format_yara_scan_markdown(yr if isinstance(yr, dict) else None)
        head = hp_head
        if probe_md.strip():
            head += probe_md.strip() + "\n\n---\n\n"
        if mw_md.strip():
            head += mw_md.strip() + "\n\n---\n\n"
        if yr_md.strip():
            head += yr_md.strip() + "\n\n---\n\n"
        md = head + "\n".join(
            [
                f"## AI report · `{risk}` · _{mode}_",
                "",
                body,
                "",
                "### Actions",
                "",
                act_lines,
                "",
            ]
        )
        self.query_one("#analyze-result", Markdown).update(md)
        self.notify("Analysis complete", severity="information")
        try:
            self.app.query_one(HistoryPane).refresh_table()
            self.app.query_one(SessionsPane).refresh_table()
        except Exception:
            pass


class DoctorPane(VerticalScroll):
    def compose(self) -> ComposeResult:
        yield Markdown("", id="doctor-md")

    def on_mount(self) -> None:
        self.refresh_doc()

    def refresh_doc(self) -> None:
        self.query_one("#doctor-md", Markdown).update(_doctor_markdown(get_settings()))


class PathsPane(VerticalScroll):
    def compose(self) -> ComposeResult:
        yield Markdown("", id="paths-md")

    def on_mount(self) -> None:
        self.refresh_doc()

    def refresh_doc(self) -> None:
        self.query_one("#paths-md", Markdown).update(_paths_markdown(get_settings()))


class HelpPane(VerticalScroll):
    def compose(self) -> ComposeResult:
        yield Markdown(HELP_TEXT)


class ArchitecturePane(VerticalScroll):
    def compose(self) -> ComposeResult:
        yield Static("[bold cyan]Architecture[/bold cyan] — how Sentinel-X works", classes="pane-title")
        yield Markdown(ARCHITECTURE_MARKDOWN)


class SettingsPane(VerticalScroll):
    """LLM vendor: status + in-TUI setup wizard."""

    def compose(self) -> ComposeResult:
        yield Static(
            "[bold cyan]Provider — LLM[/bold cyan] — Anthropic · OpenAI · DeepSeek",
            classes="pane-title",
        )
        yield Horizontal(
            Button("Interactive setup…", variant="success", id="settings-wizard"),
            Button("Refresh status", variant="primary", id="settings-refresh"),
            classes="toolbar",
        )
        yield Markdown("", id="settings-md")

    def on_mount(self) -> None:
        self.refresh_doc()

    def refresh_doc(self) -> None:
        clear_active_llm_cache()
        get_settings.cache_clear()
        self.query_one("#settings-md", Markdown).update(_provider_settings_markdown(get_settings()))

    @on(Button.Pressed, "#settings-wizard")
    def open_wizard(self) -> None:
        def done(saved: bool | None) -> None:
            if saved:
                self.refresh_doc()

        self.app.push_screen(ConfigureWizardScreen(), callback=done)

    @on(Button.Pressed, "#settings-refresh")
    def on_refresh_settings(self) -> None:
        self.refresh_doc()
        self.notify("Reloaded provider status from disk/env")


class SentinelTuiApp(App[None]):
    TITLE = "Sentinel-X"
    SUB_TITLE = "multi-agent security"

    CSS = """
    Screen {
        background: #0d1117;
    }
    #sidebar {
        width: 28;
        min-width: 26;
        height: 1fr;
        border-right: heavy #2389da44;
        background: #0d111722;
    }
    #nav-label {
        padding: 1 1 0 2;
        text-style: bold;
        color: #58a6ff;
    }
    OptionList {
        padding: 0 1;
        height: 1fr;
        border: none;
        background: transparent;
    }
    OptionList:focus > .option-list--option-highlighted {
        background: #1f6feb55;
    }
    #body {
        width: 1fr;
        height: 1fr;
        padding: 0 1;
    }
    ContentSwitcher {
        height: 1fr;
    }
    .pane-title {
        padding: 1 0 0 0;
        margin-bottom: 1;
    }
    DataTable {
        height: 14;
        border: tall #2389da;
        margin-bottom: 1;
    }
    .toolbar {
        height: auto;
        margin-bottom: 1;
    }
    #hist-preview {
        height: auto;
        max-height: 12;
        border: solid #30363d;
        padding: 1;
        margin-top: 1;
    }
    HelpModal {
        align: center middle;
    }
    HelpModal Vertical {
        width: 78;
        max-height: 26;
        border: thick #58a6ff;
        background: #161b22;
        padding: 1 2;
    }
    HelpModal VerticalScroll {
        max-height: 20;
    }
    HelpModal Button {
        margin-top: 1;
        align: center middle;
    }
    LoadingIndicator {
        width: auto;
        margin-left: 2;
    }
    .analyze-switch-row {
        height: auto;
        margin-bottom: 1;
        align: left middle;
    }
    .analyze-switch-row Label {
        width: 1fr;
        margin-right: 2;
    }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit", show=True),
        Binding("h", "help_modal", "Help", show=True),
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="root"):
            with Vertical(id="sidebar"):
                yield Static("Navigate", id="nav-label")
                yield OptionList(
                    Option("Home — overview", id="welcome"),
                    Option("Architecture — how it works", id="architecture"),
                    Option("Provider — LLM setup", id="settings"),
                    Option("History — saved runs", id="history"),
                    Option("Inspect — by run id", id="inspect"),
                    Option("Sessions — recall audit", id="sessions"),
                    Option("Analyze — run pipeline", id="analyze"),
                    Option("Doctor — readiness", id="doctor"),
                    Option("Paths — files", id="paths"),
                    Option("Help — keys", id="help"),
                    id="nav",
                )
            with Vertical(id="body"):
                with ContentSwitcher(initial="welcome", id="switcher"):
                    yield WelcomePane(id="welcome")
                    yield ArchitecturePane(id="architecture")
                    yield SettingsPane(id="settings")
                    yield HistoryPane(id="history")
                    yield InspectPane(id="inspect")
                    yield SessionsPane(id="sessions")
                    yield AnalyzePane(id="analyze")
                    yield DoctorPane(id="doctor")
                    yield PathsPane(id="paths")
                    yield HelpPane(id="help")
        yield Footer()

    def on_mount(self) -> None:
        self._prev_nav = ""
        self.query_one(OptionList).focus()

    @on(OptionList.OptionHighlighted, "#nav")
    def nav_highlight(self, event: OptionList.OptionHighlighted) -> None:
        opt_id = event.option_id
        if opt_id is None:
            return
        switcher = self.query_one(ContentSwitcher)
        try:
            switcher.current = opt_id
        except ValueError:
            self.notify(f"Unknown pane `{opt_id}`", severity="error")
            return
        prev = getattr(self, "_prev_nav", "")
        self._prev_nav = opt_id
        if opt_id == "history" and opt_id != prev:
            self.query_one(HistoryPane).refresh_table()
        elif opt_id == "sessions" and opt_id != prev:
            self.query_one(SessionsPane).refresh_table()
        elif opt_id == "settings":
            self.query_one(SettingsPane).refresh_doc()
        elif opt_id == "doctor":
            self.query_one(DoctorPane).refresh_doc()
        elif opt_id == "paths":
            self.query_one(PathsPane).refresh_doc()

    def action_help_modal(self) -> None:
        self.push_screen(HelpModal())

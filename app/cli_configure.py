"""Interactive provider setup (`sentinel-x configure`) with Rich prompts."""

from __future__ import annotations

import typer
from rich.panel import Panel
from rich.prompt import Confirm, Prompt

from app.cli_ui import console, print_banner, print_panel_title
from app.configure_common import PROVIDER_DEFAULTS
from app.llm.active_llm import ProviderId, clear_active_llm_cache, resolve_active_llm_config
from app.user_config_store import UserLLMConfig, config_path, save_user_llm_config

_PROVIDER_MENU = """\
[accent]Choose your AI provider[/accent]

  [brand]1[/brand]  Claude      (Anthropic API)
  [brand]2[/brand]  GPT         (OpenAI API)
  [brand]3[/brand]  DeepSeek    (OpenAI-compatible API)

Enter [brand]1[/brand], [brand]2[/brand], or [brand]3[/brand]"""


def _pick_provider() -> ProviderId:
    console.print(_PROVIDER_MENU)
    choice = Prompt.ask("[accent]Provider[/accent]", choices=["1", "2", "3"], default="3")
    return {
        "1": ProviderId.ANTHROPIC,
        "2": ProviderId.OPENAI,
        "3": ProviderId.DEEPSEEK,
    }[choice]


def _mask_key(key: str) -> str:
    if len(key) <= 8:
        return "****"
    return key[:4] + "…" + key[-4:]


def run_configuration_wizard() -> None:
    """Guide the user through provider → API key → models → save."""
    print_banner()
    print_panel_title("Configure AI", "Select vendor, paste API key, set models — saved locally.")

    provider = _pick_provider()
    pid = provider.value
    defaults = PROVIDER_DEFAULTS[pid]
    console.print(f"[muted]{defaults['hint']}[/muted]\n")

    api_key = Prompt.ask("[accent]API key[/accent]", password=True)
    api_key = (api_key or "").strip()
    if not api_key:
        console.print("[err]API key cannot be empty.[/err]")
        raise typer.Exit(1)

    console.print(
        f"\n[muted]Default analyst model:[/muted] [brand]{defaults['model']}[/brand]\n"
        f"[muted]Default chat model:[/muted]    [brand]{defaults['chat_model']}[/brand]"
    )
    model = Prompt.ask("[accent]Analyst model[/accent] (LangGraph agents)", default=defaults["model"])
    chat_model = Prompt.ask("[accent]Chat model[/accent] (assistant / REPL)", default=defaults["chat_model"])

    api_base_default = defaults["api_base"] or ""
    custom_base = Confirm.ask(
        "[accent]Custom API base URL?[/accent] (proxies, Azure OpenAI, self-hosted gateways)",
        default=False,
    )
    api_base: str | None = None
    if custom_base:
        raw = Prompt.ask("[accent]API base URL[/accent]", default=api_base_default).strip()
        api_base = raw or None

    adv = Confirm.ask("[accent]Advanced[/accent]: tune timeout / max_tokens / temperature?", default=False)
    timeout_seconds = 120.0
    max_tokens = 4096
    temperature = 0.2
    if adv:
        timeout_seconds = float(Prompt.ask("Timeout (seconds)", default="120"))
        max_tokens = int(Prompt.ask("Max tokens", default="4096"))
        temperature = float(Prompt.ask("Temperature", default="0.2"))

    cfg = UserLLMConfig(
        provider=pid,
        api_key=api_key,
        api_base=api_base,
        model=model.strip(),
        chat_model=chat_model.strip(),
        timeout_seconds=timeout_seconds,
        max_tokens=max_tokens,
        temperature=temperature,
    )

    path = save_user_llm_config(cfg)
    clear_active_llm_cache()

    console.print()
    console.print(Panel.fit(
        f"[ok]Active configuration saved[/ok]\n\n"
        f"[muted]Path:[/muted] {path}\n"
        f"[muted]Provider:[/muted] {pid}\n"
        f"[muted]Analyst model:[/muted] {cfg.model}\n"
        f"[muted]Chat model:[/muted] {cfg.chat_model or cfg.model}",
        border_style="green",
        title="Sentinel-X",
    ))


def show_configuration() -> None:
    print_banner()
    try:
        c = resolve_active_llm_config()
    except RuntimeError as exc:
        console.print(f"[warn]{exc}[/warn]")
        raise typer.Exit(1) from exc

    console.print(Panel.fit(
        f"[accent]Active LLM[/accent]\n\n"
        f"[muted]Provider:[/muted]     {c.provider.value}\n"
        f"[muted]API key:[/muted]       {_mask_key(c.api_key)}\n"
        f"[muted]API base:[/muted]      {c.api_base or '(vendor default)'}\n"
        f"[muted]Analyst model:[/muted] {c.model}\n"
        f"[muted]Chat model:[/muted]    {c.chat_model}\n",
        border_style="cyan",
        title="Sentinel-X",
    ))


def print_config_path() -> None:
    print_banner()
    console.print(f"[muted]Config file:[/muted] [brand]{config_path()}[/brand]")


def register_configure_cli(app: typer.Typer) -> None:
    grp = typer.Typer(help="Set Claude, GPT, or DeepSeek + models (saved locally).")

    @grp.callback(invoke_without_command=True)
    def _configure_root(ctx: typer.Context) -> None:
        if ctx.invoked_subcommand is None:
            run_configuration_wizard()

    @grp.command("show")
    def _show() -> None:
        """Show active provider and models (API key masked)."""
        show_configuration()

    @grp.command("path")
    def _path() -> None:
        """Print the path to config.json."""
        print_config_path()

    app.add_typer(grp, name="configure")

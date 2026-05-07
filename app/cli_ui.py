"""Shared Rich console theme and branding for the CLI."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.theme import Theme

THEME = Theme(
    {
        "brand": "bold cyan",
        "brand.dim": "cyan",
        "accent": "bold white",
        "muted": "dim white",
        "ok": "bold green",
        "warn": "yellow",
        "err": "bold red",
    }
)

console = Console(theme=THEME)

BANNER_LINES = (
    "[brand]╭────────────────────────────────────────────╮[/brand]",
    "[brand]│[/brand]  [accent]Sentinel-X[/accent][muted]  multi-agent security CLI[/muted]     [brand]│[/brand]",
    "[brand]│[/brand]  [muted]Claude · GPT · DeepSeek[/muted]                  [brand]│[/brand]",
    "[brand]╰────────────────────────────────────────────╯[/brand]",
)


def print_banner() -> None:
    for line in BANNER_LINES:
        console.print(line)


def print_panel_title(title: str, subtitle: str = "") -> None:
    text = f"[accent]{title}[/accent]"
    if subtitle:
        text += f"\n[muted]{subtitle}[/muted]"
    console.print(Panel.fit(text, border_style="cyan", padding=(1, 2)))


@contextmanager
def status_spinner(message: str) -> Iterator[None]:
    with console.status(f"[bold cyan]{message}[/bold cyan]", spinner="dots"):
        yield


def print_markdown(text: str) -> None:
    console.print(Markdown(text))


def print_analysis_report(
    analysis: str,
    actions: list[str],
    risk: str,
    *,
    mode: str | None = None,
    plain: bool = False,
) -> None:
    suffix = f" [muted]({mode})[/muted]" if mode else ""
    console.rule(f"[accent]Risk[/accent]: [bold]{risk}[/bold]{suffix}", style="cyan")
    console.print()
    if plain:
        console.print(analysis)
    else:
        console.print(Markdown(analysis))
    console.print()
    if actions:
        console.print("[accent]Actions[/accent]")
        for i, a in enumerate(actions, 1):
            console.print(f"  [brand]{i}.[/brand] {a}")

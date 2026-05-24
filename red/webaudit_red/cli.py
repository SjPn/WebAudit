"""CLI for WEBAUDIT-Red."""

from __future__ import annotations

import asyncio

import typer
from rich.console import Console
from rich.markdown import Markdown

from webaudit_red.agent.loop import RedAgentLoop, new_engagement
from webaudit_red.auth_check import AuthorizationError, load_authorization_text
from webaudit_red.config import get_settings
from webaudit_red import engagements

app = typer.Typer(name="webaudit-red", help="WEBAUDIT-Red — authorized AI red team (Variant C)")
console = Console()


@app.command()
def run(
    target: str = typer.Option(..., "--target", "-t", help="Authorized target URL"),
    objective: str = typer.Option(
        "Perform authorized web pentest: recon, WEBAUDIT scan, targeted checks, report.",
        "--objective",
        "-o",
    ),
    auth_text: str | None = typer.Option(None, "--auth-text", help="Authorization statement"),
) -> None:
    """Run a red team engagement in the foreground."""
    try:
        auth = load_authorization_text(auth_text)
    except AuthorizationError as e:
        console.print(f"[red]Error:[/] {e}")
        raise typer.Exit(1) from e
    state = new_engagement(target, auth)
    console.print("[bold red]WEBAUDIT-Red[/] — authorized engagement only\n")
    console.print(f"Target: {target}\n")

    loop = RedAgentLoop(state)
    asyncio.run(loop.run(objective))
    engagements.save(state)

    console.print(f"\n[green]Status:[/] {state.status} ({state.turns} turns)")
    for line in state.transcript[-15:]:
        console.print(line[:500])


@app.command()
def serve() -> None:
    """Start Red API on port 8100."""
    import uvicorn

    s = get_settings()
    uvicorn.run("webaudit_red.api:app", host=s.host, port=s.port, reload=s.debug)


@app.command()
def disclaimer() -> None:
    from pathlib import Path

    p = Path(__file__).resolve().parent.parent / "DISCLAIMER.md"
    console.print(Markdown(p.read_text(encoding="utf-8")))


if __name__ == "__main__":
    app()

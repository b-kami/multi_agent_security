"""
Multi-Agent Cybersecurity System — CLI Entry Point
====================================================
Interactive terminal interface built with Rich.
Supports individual agent modes and a full-pipeline option.
Saves reports as timestamped JSON files.
"""

import json
import os
import sys
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, IntPrompt
from rich.text import Text
from rich.syntax import Syntax
from rich import box
from colorama import init as colorama_init

from core.dispatcher import TaskDispatcher
from core.recommendation_system import RecommendationSystem

# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------
colorama_init()
console = Console()

# Quiet noisy loggers unless DEBUG is explicitly requested
if os.getenv("DEBUG", "").lower() not in ("1", "true", "yes"):
    logging.basicConfig(level=logging.WARNING)
else:
    logging.basicConfig(level=logging.DEBUG)

REPORTS_DIR = Path(__file__).resolve().parent / "reports"
SAMPLE_LOGS_DIR = Path(__file__).resolve().parent / "data" / "sample_logs"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _save_report(report: Dict[str, Any], label: str) -> str:
    """Persist a report as a timestamped JSON file and return the path."""
    REPORTS_DIR.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{label}_{ts}.json"
    filepath = REPORTS_DIR / filename

    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)
    return str(filepath)


def _display_json_panel(data: Dict[str, Any], title: str) -> None:
    """Pretty-print a dict as a syntax-highlighted JSON panel."""
    # Remove internal metadata before display
    display_data = {k: v for k, v in data.items() if not k.startswith("_")}
    json_str = json.dumps(display_data, indent=2, default=str)
    syntax = Syntax(json_str, "json", theme="monokai", word_wrap=True)
    console.print(Panel(syntax, title=title, border_style="cyan", box=box.ROUNDED))


def _display_result_table(result: Dict[str, Any], task_type: str) -> None:
    """Display a summary table tailored to the task type."""
    table = Table(
        title=f"🔍 {task_type.upper()} Analysis Summary",
        box=box.ROUNDED,
        border_style="green",
        show_lines=True,
    )

    if task_type == "email":
        table.add_column("Field", style="bold cyan", width=20)
        table.add_column("Value", style="white")
        table.add_row("Verdict", _style_verdict(result.get("verdict", "N/A")))
        table.add_row("Risk Score", _style_risk_score(result.get("risk_score", 0)))
        table.add_row("Explanation", str(result.get("explanation", ""))[:300])
        indicators = result.get("indicators", [])
        table.add_row("Indicators", ", ".join(indicators[:10]) if indicators else "None")

    elif task_type == "log":
        table.add_column("Field", style="bold cyan", width=20)
        table.add_column("Value", style="white")
        table.add_row("Risk Level", _style_verdict(result.get("risk_level", "N/A")))
        anomalies = result.get("anomalies", [])
        table.add_row("Anomalies", str(len(anomalies)))
        tactics = result.get("tactics", [])
        if tactics:
            tactic_strs = [
                f"{t.get('tactic', '?')} ({t.get('confidence', '?')}%)"
                for t in tactics[:5]
            ]
            table.add_row("Tactics", ", ".join(tactic_strs))
        table.add_row("Explanation", str(result.get("explanation", ""))[:300])

    elif task_type == "ip":
        table.add_column("Field", style="bold cyan", width=20)
        table.add_column("Value", style="white")
        hosts = result.get("hosts", [])
        table.add_row("Hosts Analysed", str(len(hosts)))
        cves = result.get("cves", [])
        table.add_row("CVEs Found", str(len(cves)))
        table.add_row("Risk Summary", str(result.get("risk_summary", ""))[:300])
        recs = result.get("recommendations", [])
        table.add_row("Top Recommendations", "\n".join(recs[:3]) if recs else "None")

    console.print(table)


def _style_verdict(verdict: str) -> str:
    """Colourise verdict/risk strings."""
    v = verdict.lower()
    if v in ("phishing", "critical", "high"):
        return f"[bold red]{verdict.upper()}[/bold red]"
    if v in ("suspicious", "medium"):
        return f"[bold yellow]{verdict.upper()}[/bold yellow]"
    return f"[bold green]{verdict.upper()}[/bold green]"


def _style_risk_score(score: Any) -> str:
    """Colourise numeric risk scores."""
    try:
        s = int(score)
    except (ValueError, TypeError):
        return str(score)
    if s >= 70:
        return f"[bold red]{s}/100[/bold red]"
    if s >= 40:
        return f"[bold yellow]{s}/100[/bold yellow]"
    return f"[bold green]{s}/100[/bold green]"


# ---------------------------------------------------------------------------
# Input collectors
# ---------------------------------------------------------------------------
def _get_email_input() -> str:
    """Prompt the user for email text (multi-line)."""
    console.print(
        "\n[bold cyan]Paste the raw email text below.[/bold cyan]\n"
        "[dim](Type 'END' on a new line when finished)[/dim]\n"
    )
    lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        lines.append(line)
    return "\n".join(lines)


def _get_log_input() -> str:
    """Prompt for log content – either paste or provide a file path."""
    choice = Prompt.ask(
        "\n[bold cyan]Log input method[/bold cyan]",
        choices=["paste", "file"],
        default="paste",
    )

    if choice == "file":
        path = Prompt.ask("[bold cyan]Enter log file path[/bold cyan]")
        path = path.strip().strip('"').strip("'")
        if not os.path.isfile(path):
            console.print(f"[red]File not found: {path}[/red]")
            return ""
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()

    console.print(
        "\n[bold cyan]Paste log content below.[/bold cyan]\n"
        "[dim](Type 'END' on a new line when finished)[/dim]\n"
    )
    lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        lines.append(line)
    return "\n".join(lines)


def _get_ip_input() -> str:
    """Prompt for an IP/CIDR range."""
    return Prompt.ask(
        "\n[bold cyan]Enter IP range (CIDR notation, e.g. 192.168.1.0/24)[/bold cyan]"
    )


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
BANNER = r"""
[bold cyan]
 ███╗   ███╗ █████╗ ███████╗███████╗
 ████╗ ████║██╔══██╗██╔════╝██╔════╝
 ██╔████╔██║███████║███████╗███████╗
 ██║╚██╔╝██║██╔══██║╚════██║╚════██║
 ██║ ╚═╝ ██║██║  ██║███████║███████║
 ╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝
[/bold cyan]
[bold white]  Multi-Agent Security System[/bold white]
[dim]  Email · Logs · IP · Threat Correlation[/dim]
"""


# ---------------------------------------------------------------------------
# Main menu
# ---------------------------------------------------------------------------
def main() -> None:
    """Launch the interactive CLI."""
    console.print(BANNER)
    console.print(
        Panel(
            "[bold]Choose an analysis mode:[/bold]\n\n"
            "  [cyan]1[/cyan] — Email Phishing Analysis\n"
            "  [cyan]2[/cyan] — Log Anomaly Detection\n"
            "  [cyan]3[/cyan] — IP Range Vulnerability Scan\n"
            "  [cyan]4[/cyan] — Full Pipeline (all 3 agents + correlation)\n"
            "  [cyan]0[/cyan] — Exit\n",
            title="Main Menu",
            border_style="blue",
            box=box.ROUNDED,
        )
    )

    choice = IntPrompt.ask("[bold]Select option[/bold]", choices=["0", "1", "2", "3", "4"])

    dispatcher = TaskDispatcher()
    recommendation = RecommendationSystem()

    if choice == 0:
        console.print("[dim]Goodbye![/dim]")
        sys.exit(0)

    # ---- Single-agent modes ----
    if choice in (1, 2, 3):
        if choice == 1:
            text = _get_email_input()
            task_type = "email"
        elif choice == 2:
            text = _get_log_input()
            task_type = "log"
        else:
            text = _get_ip_input()
            task_type = "ip"

        if not text.strip():
            console.print("[red]No input provided. Aborting.[/red]")
            return

        with console.status("[bold green]Analysing …[/bold green]", spinner="dots"):
            output = dispatcher.dispatch(text, task_type=task_type)

        result = output.get("result", {})
        _display_result_table(result, task_type)
        _display_json_panel(result, f"{task_type.upper()} — Full Result")

        report_path = _save_report(output, task_type)
        console.print(f"\n[dim]Report saved → {report_path}[/dim]")

    # ---- Full pipeline ----
    elif choice == 4:
        console.print(
            "\n[bold yellow]Full Pipeline[/bold yellow] — provide input for each agent.\n"
            "[dim]Leave blank to skip an agent.[/dim]\n"
        )

        email_text = _get_email_input()
        log_content = _get_log_input()
        ip_range = _get_ip_input()

        if not any([email_text.strip(), log_content.strip(), ip_range.strip()]):
            console.print("[red]No inputs provided. Aborting.[/red]")
            return

        with console.status(
            "[bold green]Running full pipeline …[/bold green]", spinner="dots"
        ):
            combined = dispatcher.dispatch_full_pipeline(
                email_text=email_text or None,
                log_content=log_content or None,
                cidr_range=ip_range or None,
            )

            # Display individual results
            for agent_type, result in combined.items():
                if isinstance(result, dict):
                    _display_result_table(result, agent_type)

            # Cross-context correlation
            final_report = recommendation.correlate(combined)

        # Display correlation results
        console.print()
        _display_json_panel(final_report, "🔗 Cross-Context Correlation Report")

        report_path = _save_report(final_report, "full_pipeline")
        console.print(f"\n[dim]Full report saved → {report_path}[/dim]")

    console.print("\n[bold cyan]Done.[/bold cyan] Run again? [dim]python main.py[/dim]\n")


if __name__ == "__main__":
    main()

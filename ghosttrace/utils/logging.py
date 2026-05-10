"""Rich UI components — banners, animations, spinners, threat gauges."""
import time
import random
from rich.console import Console
from rich.text import Text
from rich.panel import Panel
from rich.align import Align
from rich.columns import Columns
from rich.style import Style
from rich.live import Live
from rich.table import Table

console = Console()

BANNER = r"""
   ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗████████╗██████╗  █████╗  ██████╗███████╗
  ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝
  ██║  ███╗███████║██║   ██║███████╗   ██║      ██║   ██████╔╝███████║██║     █████╗  
  ██║   ██║██╔══██║██║   ██║╚════██║   ██║      ██║   ██╔══██╗██╔══██║██║     ██╔══╝  
  ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║      ██║   ██║  ██║██║  ██║╚██████╗███████╗
   ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝
"""

GHOST_SMALL = r"""
    .--.
   |o_o |
   |:_/ |
  //   \ \
 (|     | )
/'\_   _/`\
\___)=(___/
"""

SKULL = r"""
     ____
    /    \
   | O  O |
   |  __  |
    \____/
"""

SCAN_FRAMES = [
    "⠋ Scanning", "⠙ Scanning.", "⠹ Scanning..", "⠸ Scanning...",
    "⠼ Scanning.", "⠴ Scanning..", "⠦ Scanning...", "⠧ Scanning.",
    "⠇ Scanning..", "⠏ Scanning..."
]

GLITCH_CHARS = "░▒▓█▄▀▐▌╗╔╚╝║═╠╣╦╩╬"


def print_banner():
    """Print the animated GhostTrace banner."""
    # Build the banner with a gradient color effect
    lines = BANNER.strip().split("\n")
    colors = [
        "#ff0055", "#ff0066", "#ff0077", "#ff1188", "#ff2299",
        "#dd33aa", "#bb44bb", "#9955cc", "#7766dd", "#5577ee",
    ]

    styled_lines = []
    for i, line in enumerate(lines):
        color = colors[i % len(colors)]
        styled_lines.append(f"[{color}]{line}[/{color}]")

    banner_text = "\n".join(styled_lines)

    console.print()
    console.print(banner_text, highlight=False)
    console.print(
        Align.center(
            "[dim]╔══════════════════════════════════════════════════════════════╗[/dim]\n"
            "[dim]║[/dim]  [bold white]ML + RAG Threat Intelligence · Anomaly Detection Engine[/bold white]  [dim]║[/dim]\n"
            "[dim]║[/dim]  [dim italic]v2.0.0 · Local · Private · No Cloud · No Telemetry[/dim italic]       [dim]║[/dim]\n"
            "[dim]╚══════════════════════════════════════════════════════════════╝[/dim]"
        )
    )
    console.print()


def glitch_text(text: str, intensity: int = 3) -> str:
    """Apply a glitch effect to text."""
    result = list(text)
    for _ in range(intensity):
        pos = random.randint(0, len(result) - 1)
        result[pos] = random.choice(GLITCH_CHARS)
    return "".join(result)


def animated_spinner(message: str, duration: float = 1.5):
    """Show an animated spinner for a brief moment."""
    frames = ["⣾", "⣽", "⣻", "⢿", "⡿", "⣟", "⣯", "⣷"]
    end_time = time.time() + duration
    i = 0
    while time.time() < end_time:
        console.print(f"\r  [cyan]{frames[i % len(frames)]}[/cyan] [bold]{message}[/bold]", end="")
        time.sleep(0.08)
        i += 1
    console.print(f"\r  [green]✓[/green] [bold]{message}[/bold]       ")


def threat_gauge(score: float) -> str:
    """Create a visual threat-level gauge."""
    total = 30
    filled = int(score / 100 * total)
    empty = total - filled

    if score < 40:
        color = "green"
        label = "LOW"
    elif score < 70:
        color = "yellow"
        label = "MEDIUM"
    elif score < 85:
        color = "#ff8800"
        label = "HIGH"
    else:
        color = "red"
        label = "CRITICAL"

    bar = f"[{color}]{'█' * filled}[/{color}][dim]{'░' * empty}[/dim]"
    return f"  {bar} [{color}]{score:.1f}/100 {label}[/{color}]"


def severity_badge(severity: str) -> str:
    """Return a Rich-formatted severity badge."""
    badge_map = {
        "LOW": "[black on green] LOW [/black on green]",
        "MEDIUM": "[black on yellow] MEDIUM [/black on yellow]",
        "HIGH": "[black on #ff8800] HIGH [/black on #ff8800]",
        "CRITICAL": "[white on red] CRITICAL [/white on red]",
    }
    return badge_map.get(severity, severity)


def matrix_rain(lines: int = 6, width: int = 70, duration: float = 1.2):
    """Show a brief Matrix-style rain animation."""
    chars = "ﾊﾐﾋｰｳｼﾅﾓﾆｻﾜﾂｵﾘｱﾎﾃﾏｹﾒｴｶｷﾑﾕﾗｾﾈｽﾀﾇﾍ012345789:・.=*+-<>¦|"
    end_time = time.time() + duration
    while time.time() < end_time:
        line = "".join(random.choice(chars) for _ in range(width))
        console.print(f"  [green]{line}[/green]", highlight=False)
        time.sleep(0.04)


def print_event_card(event, detailed: bool = False):
    """Print a beautifully formatted event card."""
    sev = severity_badge(event.severity)
    gauge = threat_gauge(event.ghost_score)

    # Header
    header = f"  [bold white]Event #{event.id}[/bold white]  {sev}  [dim]{event.timestamp}[/dim]"

    # Scores panel
    scores = (
        f"  [bold cyan]ML Score:[/bold cyan]   {event.ml_score:.1f}  │  "
        f"[bold magenta]Rule Score:[/bold magenta] {event.rule_score:.1f}  │  "
        f"[bold yellow]RAG Score:[/bold yellow]  {event.rag_score:.1f}"
    )

    # Process chain
    chain = f"  [bold]Process Chain:[/bold] [white]{event.process_chain}[/white]"

    # Rule hits
    rule_str = "  [bold]Rule Hits:[/bold] "
    if event.rule_hits:
        for rh in event.rule_hits.split("|"):
            rule_str += f"\n    [red]⚡[/red] {rh.strip()}"
    else:
        rule_str += "[dim]None[/dim]"

    # RAG matches
    rag_str = f"  [bold]RAG Match:[/bold] [yellow]{event.rag_matches or 'None'}[/yellow]"

    body = f"{header}\n{gauge}\n\n{scores}\n\n{chain}\n{rule_str}\n{rag_str}"

    if detailed and event.explanation:
        body += f"\n\n  [bold]Explanation:[/bold]\n  [italic]{event.explanation}[/italic]"

    console.print(Panel(
        body,
        title="[bold red]🚨 GHOST TRACE ALERT[/bold red]" if event.ghost_score >= 70 else "[bold cyan]👻 GhostTrace Event[/bold cyan]",
        border_style="red" if event.ghost_score >= 70 else "cyan",
        padding=(1, 2),
    ))


def print_status_line(label: str, value: str, color: str = "cyan"):
    """Print a formatted key-value status line."""
    console.print(f"  [dim]│[/dim] [bold]{label}:[/bold] [{color}]{value}[/{color}]")


def print_section_header(title: str):
    """Print a section header with dividers."""
    console.print()
    console.print(f"  [bold cyan]┌─ {title} {'─' * (50 - len(title))}┐[/bold cyan]")


def print_section_footer():
    """Print a section footer."""
    console.print(f"  [bold cyan]└{'─' * 54}┘[/bold cyan]")
    console.print()

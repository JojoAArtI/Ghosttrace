"""Rich UI components - banners, animations, spinners, threat gauges, boot sequences."""
import sys
import os
import time
import random
from rich.console import Console
from rich.text import Text
from rich.panel import Panel
from rich.align import Align
from rich.style import Style
from rich.table import Table
from rich.columns import Columns
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

# Force UTF-8 output on Windows
if sys.platform == "win32":
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

console = Console(force_terminal=True)

# ── Large ASCII Banner ───────────────────────────────────────────────

BANNER_LARGE = r"""
   ________               __  ______                         ___    ____
  / ____/ /_  ____  _____/ /_/_  __/________ _________      /   |  /  _/
 / / __/ __ \/ __ \/ ___/ __/ / / / ___/ __ `/ ___/ _ \    / /| |  / /
/ /_/ / / / / /_/ (__  ) /__ / / / /  / /_/ / /__/  __/   / ___ |_/ /
\____/_/ /_/\____/____/\__/ /_/ /_/   \__,_/\___/\___/   /_/  |_/___/
"""

GHOST_ASCII = r"""
      __
     ( o>
     ///\
     \V_/_
"""

SKULL_ASCII = r"""
             8
           .d8b.
       _.d8888888b._
     .88888888888888b.
    d88888888888888888b
    8888888888888888888
    Y88888888888888888P
     'Y8888888888888P'
   _..._ 'Y88888P' _..._
 .d88888b. Y888P .d88888b.
d888888888b 888 d88888888b
888P  `Y8888888888P'  Y888
 b8b    Y88888888P    d8Y
  `"'  #############  '"`
         dP d8b Yb
     Ob=dP d888b Yb=dO
      `"` O88888O `"`
           'Y8P'
             '

"""

ROSE_ASCII = r"""
            .-------.
            |(~\o/~)|
          _.||\/X\/||._
       ,-"  || \ / ||  "-,
     ,'  () ||o X o|| ()  ',
    / ()  ,-|| / \ ||-,  () \
   : o  ,'  ||/\X/\||  ',  o ;
.----------._)~   ~(_.----------.
|\/)~~(\/\   (~\ /~)   /\/)~~(\/|
|(X () X) >o  >-X-<  o< (X () X)|
|/\)__(/\/  _(_/|\_)_  \/\)__(/\|
'----------' )     ( '----------'
   ; o  ',  ||\/~\/||  ,'  o ;
    \ ()  '-|| \o/ ||-'  () /
     ',  () |(~\ /~)| ()  ,'
       '-._ ||\/X\/|| _.-'
           '|| \ / ||'
            ||  X  ||
            ||\(/\/||
            ||=)O(=||
            ||/\/)\||
            ||  X  ||
            || / \ ||
            ||/\X/\||
            |(_/o\_)|
            '._____.'

"""

EYE_ASCII = r"""
     /\  /\
    /  \/  \
   / /\ \/\ \
   \ \/\ \/ /
    \/ /\/ /
    / /\/ /\
   / /\  /\ \
  / /  \/  \ \
  \ \  /\  / /
   \ \/  \/ /
    \/ /\/ /
    / /\/ /\
   / /\ \/\ \
   \ \/\ \/ /
    \  /\  /
     \/  \/
"""

# ── Color Palettes ───────────────────────────────────────────────────

GRADIENT_CYBER = ["#ff0055", "#ff1166", "#ee2277", "#dd3388", "#cc4499",
                  "#bb55aa", "#aa66bb", "#9977cc", "#8888dd", "#7799ee"]
GRADIENT_FIRE  = ["#ff0000", "#ff2200", "#ff4400", "#ff6600", "#ff8800",
                  "#ffaa00", "#ffcc00", "#ffee00", "#ffff33", "#ffff66"]
GRADIENT_ICE   = ["#00ffff", "#00ddff", "#00bbff", "#0099ff", "#0077ff",
                  "#0055ff", "#0033ff", "#0011ff", "#2200ff", "#4400ff"]
GRADIENT_TOXIC = ["#00ff00", "#11ee00", "#22dd00", "#33cc00", "#44bb00",
                  "#55aa00", "#669900", "#778800", "#887700", "#996600"]


def _gradient_text(text: str, colors: list) -> str:
    """Apply a gradient color to each line of text."""
    lines = text.strip().split("\n")
    styled = []
    for i, line in enumerate(lines):
        c = colors[i % len(colors)]
        styled.append(f"[{c}]{line}[/{c}]")
    return "\n".join(styled)


# ── Banner ───────────────────────────────────────────────────────────

def print_banner(small: bool = False):
    """Print the animated GhostTrace banner with tagline box."""
    console.print()
    console.print(_gradient_text(BANNER_LARGE, GRADIENT_CYBER), highlight=False)
    console.print(
        Align.center(
            "[dim]+==================================================================+[/dim]\n"
            "[dim]||[/dim] [bold white]ML + RAG Threat Intelligence  -  Anomaly Detection Engine[/bold white]   [dim]||[/dim]\n"
            "[dim]||[/dim] [dim italic]v3.0.0 - Local - Private - No Cloud - Zero Telemetry[/dim italic]       [dim]||[/dim]\n"
            "[dim]+==================================================================+[/dim]"
        )
    )
    console.print()


# ── Boot Sequence ────────────────────────────────────────────────────

BOOT_STEPS = [
    ("CORE", "Initializing GhostTrace kernel..."),
    ("PROC", "Loading process collector module..."),
    ("NET ", "Loading network collector module..."),
    ("FILE", "Loading file activity monitor..."),
    ("ML  ", "Loading Isolation Forest engine..."),
    ("RULE", "Loading rule-based scoring engine..."),
    ("RAG ", "Loading RAG retrieval engine..."),
    ("VECT", "Loading sentence-transformer embeddings..."),
    ("FAIS", "Loading FAISS vector index..."),
    ("DB  ", "Connecting to SQLite database..."),
    ("CFG ", "Reading configuration..."),
    ("DONE", "All systems operational."),
]

def boot_sequence(fast: bool = False):
    """Play a cool hacker-style boot sequence animation."""
    delay = 0.08 if fast else 0.18
    console.print()
    console.print("  [bold green]GHOSTTRACE BOOT SEQUENCE[/bold green]")
    console.print("  [dim]" + "=" * 50 + "[/dim]")
    for tag, msg in BOOT_STEPS:
        time.sleep(delay)
        if tag == "DONE":
            console.print(f"  [bold green][{tag}][/bold green] {msg}")
        else:
            console.print(f"  [cyan][{tag}][/cyan] [dim]{msg}[/dim]", highlight=False)
    console.print("  [dim]" + "=" * 50 + "[/dim]")
    console.print()


# ── Scan Animation ───────────────────────────────────────────────────

SCAN_PHASES = [
    ("Enumerating processes", 0.4),
    ("Mapping network connections", 0.3),
    ("Analyzing file system activity", 0.3),
    ("Extracting feature vectors", 0.2),
    ("Running Isolation Forest model", 0.4),
    ("Evaluating rule engine", 0.2),
    ("Computing behavior embeddings", 0.5),
    ("Querying threat knowledge base", 0.4),
    ("Calculating GhostScore", 0.2),
    ("Correlating findings", 0.2),
]

def scan_animation():
    """Play multi-phase scan animation."""
    with Progress(
        SpinnerColumn("dots12"),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        BarColumn(bar_width=20, complete_style="green", finished_style="green"),
        TaskProgressColumn(),
        console=console,
    ) as prog:
        for phase, dur in SCAN_PHASES:
            task = prog.add_task(phase, total=100)
            steps = random.randint(8, 15)
            for s in range(steps):
                prog.update(task, advance=100 / steps)
                time.sleep(dur / steps)
            prog.update(task, completed=100)


# ── Animated Spinner ─────────────────────────────────────────────────

def animated_spinner(message: str, duration: float = 1.5):
    """Show an animated spinner."""
    from rich.status import Status
    with Status(f"[bold]{message}[/bold]", console=console, spinner="dots12"):
        time.sleep(duration)
    console.print(f"  [green]>[/green] [bold]{message}[/bold]")


# ── Threat Gauge ─────────────────────────────────────────────────────

def threat_gauge(score: float, width: int = 30) -> str:
    """Create a visual threat-level gauge with gradient coloring."""
    filled = int(score / 100 * width)
    empty = width - filled

    if score < 40:
        color, label = "green", "LOW"
        chars = "="
    elif score < 70:
        color, label = "yellow", "MEDIUM"
        chars = "="
    elif score < 85:
        color, label = "#ff8800", "HIGH"
        chars = "#"
    else:
        color, label = "red", "CRITICAL"
        chars = "#"

    bar = f"[{color}]{chars * filled}[/{color}][dim]{'.' * empty}[/dim]"
    return f"  [{color}][{bar}] {score:.1f}/100 {label}[/{color}]"


def threat_meter_large(score: float) -> str:
    """A bigger multi-line threat meter for dashboards."""
    if score < 40:
        color, label = "green", "LOW THREAT"
    elif score < 70:
        color, label = "yellow", "ELEVATED"
    elif score < 85:
        color, label = "#ff8800", "HIGH THREAT"
    else:
        color, label = "red", "CRITICAL"

    w = 40
    filled = int(score / 100 * w)
    bar = "#" * filled + "." * (w - filled)

    return (
        f"  [{color}]+{'=' * (w + 2)}+[/{color}]\n"
        f"  [{color}]| {bar} |[/{color}]\n"
        f"  [{color}]+{'=' * (w + 2)}+[/{color}]\n"
        f"  [{color}]  THREAT LEVEL: {label}  ({score:.1f}/100)[/{color}]"
    )


# ── Severity Badge ───────────────────────────────────────────────────

def severity_badge(severity: str) -> str:
    badge_map = {
        "LOW": "[black on green] LOW [/black on green]",
        "MEDIUM": "[black on yellow] MEDIUM [/black on yellow]",
        "HIGH": "[black on #ff8800] HIGH [/black on #ff8800]",
        "CRITICAL": "[white on red] CRITICAL [/white on red]",
    }
    return badge_map.get(severity, severity)


def severity_icon(severity: str) -> str:
    icons = {"LOW": "[green]o[/green]", "MEDIUM": "[yellow]*[/yellow]",
             "HIGH": "[#ff8800]![/#ff8800]", "CRITICAL": "[red]X[/red]"}
    return icons.get(severity, "?")


# ── Matrix Rain ──────────────────────────────────────────────────────

def matrix_rain(duration: float = 1.0, width: int = 70):
    """Matrix-style rain animation."""
    chars = "0123456789abcdef@#$%&*+-=<>{}[]|/\\"
    end_time = time.time() + duration
    while time.time() < end_time:
        text = Text("  ")
        for _ in range(width):
            c = random.choice(chars)
            if random.random() < 0.08:
                text.append(c, style="bold white")
            else:
                text.append(c, style="green")
        console.print(text)
        time.sleep(0.04)


def hex_dump_fake(lines: int = 4):
    """Print fake hex dump lines for visual effect."""
    for i in range(lines):
        addr = f"{random.randint(0, 0xFFFFFF):06x}"
        hexbytes = " ".join(f"{random.randint(0,255):02x}" for _ in range(16))
        ascii_part = "".join(chr(random.randint(33, 126)) for _ in range(16))
        console.print(f"  [dim]{addr}[/dim]  [cyan]{hexbytes}[/cyan]  [dim]{ascii_part}[/dim]", highlight=False)


# ── Event Card ───────────────────────────────────────────────────────

def print_event_card(event, detailed: bool = False):
    """Print a beautifully formatted event card."""
    sev = severity_badge(event.severity)
    gauge = threat_gauge(event.ghost_score)

    header = f"  [bold white]Event #{event.id}[/bold white]  {sev}  [dim]{event.timestamp}[/dim]"

    ml_bar = _mini_bar(event.ml_score, "cyan")
    rl_bar = _mini_bar(event.rule_score, "magenta")
    rg_bar = _mini_bar(event.rag_score, "yellow")

    scores = (
        f"  [bold cyan]ML:[/bold cyan]   {event.ml_score:5.1f} {ml_bar}\n"
        f"  [bold magenta]Rule:[/bold magenta] {event.rule_score:5.1f} {rl_bar}\n"
        f"  [bold yellow]RAG:[/bold yellow]  {event.rag_score:5.1f} {rg_bar}"
    )

    chain = f"  [bold]Process Chain:[/bold] [white]{event.process_chain}[/white]"

    rule_str = "  [bold]Rule Hits:[/bold]"
    if event.rule_hits:
        for rh in event.rule_hits.split("|"):
            rule_str += f"\n    [red]>>>[/red] {rh.strip()}"
    else:
        rule_str += " [dim]None[/dim]"

    rag_str = f"  [bold]RAG Match:[/bold] [yellow]{event.rag_matches or 'None'}[/yellow]"

    body = f"{header}\n{gauge}\n\n{scores}\n\n{chain}\n{rule_str}\n{rag_str}"

    if detailed and event.explanation:
        body += f"\n\n  [bold]Explanation:[/bold]\n  [italic]{event.explanation}[/italic]"

    is_alert = event.ghost_score >= 70
    title = "[bold red]!! GHOST TRACE ALERT !![/bold red]" if is_alert else "[bold cyan]GhostTrace Event[/bold cyan]"
    border = "red" if is_alert else "cyan"

    console.print(Panel(body, title=title, border_style=border, padding=(1, 2)))


def _mini_bar(val: float, color: str, width: int = 15) -> str:
    filled = int(val / 100 * width)
    return f"[{color}]{'|' * filled}[/{color}][dim]{'.' * (width - filled)}[/dim]"


# ── Section Headers ──────────────────────────────────────────────────

def print_status_line(label: str, value: str, color: str = "cyan"):
    console.print(f"  [dim]|[/dim] [bold]{label:.<20s}[/bold] [{color}]{value}[/{color}]")


def print_section_header(title: str):
    console.print()
    w = max(54, len(title) + 6)
    console.print(f"  [bold cyan]+-- {title} {'-' * (w - len(title) - 5)}+[/bold cyan]")


def print_section_footer():
    console.print(f"  [bold cyan]+{'-' * 54}+[/bold cyan]")
    console.print()


# ── Process Tree ─────────────────────────────────────────────────────

def print_process_tree(procs: list, limit: int = 12):
    """Print a visual process tree from collected processes."""
    # Group by parent
    children: dict[str, list] = {}
    for p in procs:
        parent = p.get("parent_name", "")
        name = p.get("name", "")
        if parent and name:
            children.setdefault(parent, []).append(name)

    shown = 0
    for parent, kids in sorted(children.items(), key=lambda x: -len(x[1])):
        if shown >= limit:
            break
        unique_kids = list(set(kids))[:5]
        console.print(f"  [cyan]{parent}[/cyan]")
        for i, kid in enumerate(unique_kids):
            count = kids.count(kid)
            prefix = "  +--" if i < len(unique_kids) - 1 else "  \\--"
            extra = f" [dim](x{count})[/dim]" if count > 1 else ""
            console.print(f"  [dim]{prefix}[/dim] [white]{kid}[/white]{extra}")
        shown += 1


# ── Network Map ──────────────────────────────────────────────────────

def print_network_map(conns: list, limit: int = 10):
    """Print a visual network connection map."""
    t = Table(title="Network Connections", border_style="blue", expand=True)
    t.add_column("Local", style="cyan")
    t.add_column("-->", justify="center", style="dim")
    t.add_column("Remote", style="yellow")
    t.add_column("Status", style="green")
    t.add_column("PID", style="dim")
    for c in conns[:limit]:
        local = c.get("laddr", "?")
        remote = c.get("raddr", "?") or "[dim]---[/dim]"
        status = c.get("status", "?")
        pid = str(c.get("pid", "?"))
        t.add_row(str(local), "-->", str(remote), status, pid)
    console.print(t)


# ── Timeline ─────────────────────────────────────────────────────────

def print_timeline(events: list, limit: int = 15):
    """Print a vertical timeline of events."""
    console.print()
    console.print("  [bold cyan]EVENT TIMELINE[/bold cyan]")
    console.print("  [dim]" + "=" * 50 + "[/dim]")
    for e in events[:limit]:
        ts = (e.timestamp[:19] if e.timestamp else "")
        icon = severity_icon(e.severity)
        chain = (e.process_chain or "")[:35]
        console.print(
            f"  {icon} [dim]{ts}[/dim]  "
            f"{severity_badge(e.severity)}  "
            f"[bold]{e.ghost_score:.0f}[/bold]  "
            f"[dim]{chain}[/dim]"
        )
        console.print(f"  [dim]  |[/dim]")
    console.print("  [dim]  v[/dim]")
    console.print()


# ── Heatmap ──────────────────────────────────────────────────────────

def print_score_heatmap(events: list):
    """Print a compact heatmap of GhostScores."""
    console.print("  [bold]Score Heatmap:[/bold] ", end="")
    for e in events[:50]:
        s = e.ghost_score
        if s < 40:
            console.print("[on green] [/on green]", end="")
        elif s < 70:
            console.print("[on yellow] [/on yellow]", end="")
        elif s < 85:
            console.print("[on #ff8800] [/on #ff8800]", end="")
        else:
            console.print("[on red] [/on red]", end="")
    console.print()
    console.print("  [dim]Each block = 1 event. Green=Low Yellow=Med Orange=High Red=Crit[/dim]")

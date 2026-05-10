import typer
import time
import json
import shutil
import re
from pathlib import Path
from datetime import datetime
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.live import Live
from rich.layout import Layout
from rich.align import Align
from ghosttrace.utils.logging import (
    console, print_banner, animated_spinner, threat_gauge, threat_meter_large,
    severity_badge, severity_icon, print_event_card, matrix_rain, hex_dump_fake,
    print_section_header, print_section_footer, print_status_line,
    boot_sequence, scan_animation, print_process_tree, print_network_map,
    print_timeline, print_score_heatmap, ROSE_ASCII, SKULL_ASCII, GHOST_ASCII,
)
from ghosttrace.utils.paths import init_paths, MODELS_DIR, KB_DIR, GHOSTTRACE_DIR
from ghosttrace.config import save_config, get_config, DEFAULT_CONFIG
from ghosttrace.database import init_db, get_session
from ghosttrace.models import Event, TrainingSnapshot

app = typer.Typer(
    help="GhostTrace AI — ML + RAG System Behavior Analysis",
    invoke_without_command=True,
    no_args_is_help=False,
)

# ── Helpers ──────────────────────────────────────────────────────────

def _parse_duration(d: str) -> int:
    if d.endswith("s"): return int(d[:-1])
    if d.endswith("m"): return int(d[:-1]) * 60
    if d.endswith("h"): return int(d[:-1]) * 3600
    return int(d)

def _collect_once(config):
    from ghosttrace.collectors.process_collector import get_processes
    from ghosttrace.collectors.network_collector import get_network_connections
    from ghosttrace.collectors.system_collector import get_system_stats
    from ghosttrace.collectors.file_collector import get_file_events
    return get_system_stats(), get_processes(), get_network_connections(), get_file_events()

def _analyze(config, session, model):
    from ghosttrace.features.feature_engine import extract_features, vectorize_features
    from ghosttrace.features.behavior_text import generate_behavior_text
    from ghosttrace.ml.scoring import calculate_ghost_score, get_severity
    from ghosttrace.rules.rule_engine import evaluate_rules
    from ghosttrace.rag.retriever import retrieve_similar

    stats, procs, net, f_events = _collect_once(config)
    f_dict = extract_features(stats, procs, net, f_events)
    b_text = generate_behavior_text(procs, net, f_events, stats)
    f_vec = vectorize_features(f_dict)

    try:
        ml_score = model.score(f_vec)
    except Exception:
        ml_score = 0.0

    rule_score, hits = evaluate_rules(f_dict, procs)
    rag_matches, rag_score = retrieve_similar(b_text)
    ghost_score = calculate_ghost_score(ml_score, rule_score, rag_score)
    severity = get_severity(ghost_score)

    chain = f"{procs[0].get('parent_name','')}->{procs[0].get('name','')}" if procs else ""
    top_rag = rag_matches[0]['title'] if rag_matches else "None"
    explanation = (
        f"This event was flagged because the behavior differed from the learned baseline. "
        f"ML anomaly score: {ml_score:.1f}. Rule engine matched {len(hits)} rules. "
        f"Closest threat pattern: {top_rag}."
    )

    event = Event(
        timestamp=datetime.now().isoformat(), event_type="scan",
        process_name=procs[0].get('name','') if procs else "",
        parent_process_name=procs[0].get('parent_name','') if procs else "",
        process_chain=chain, cpu_percent=stats.get('cpu_percent'),
        memory_percent=stats.get('memory_percent'),
        network_connections=stats.get('network_connection_count'),
        open_ports=json.dumps(list(set(c.get('lport') for c in net if c.get('lport')))),
        file_activity_count=f_events, behavior_text=b_text,
        ml_score=ml_score, rule_score=rule_score, rag_score=rag_score,
        ghost_score=ghost_score, severity=severity,
        rule_hits="|".join(hits),
        rag_matches="|".join(m['title'] for m in rag_matches),
        explanation=explanation, raw_json=json.dumps(f_dict),
    )
    session.add(event)
    session.commit()

    threshold = config.get("anomaly_threshold", 70)
    if ghost_score >= threshold:
        print_event_card(event, detailed=True)
    else:
        console.print(f"  [dim]Event #{event.id}[/dim]  {severity_badge(severity)}  Score {ghost_score:.1f}  [dim]{chain}[/dim]")
    return event

# ── Default callback — show banner if no command ─────────────────────

@app.callback()
def main(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        print_banner()
        console.print(Align.center("[dim]Run [bold]python -m ghosttrace --help[/bold] for commands[/dim]\n"))

# ── INIT ─────────────────────────────────────────────────────────────

@app.command("init", help="Initialize GhostTrace environment.")
def cmd_init():
    print_banner()
    init_paths()
    save_config(DEFAULT_CONFIG)
    init_db()
    boot_sequence()
    print_section_header("Environment Ready")
    print_status_line("Config", str(GHOSTTRACE_DIR / "config.toml"))
    print_status_line("Database", str(GHOSTTRACE_DIR / "ghosttrace.db"))
    print_status_line("Models", str(MODELS_DIR))
    print_status_line("Reports", str(GHOSTTRACE_DIR / "reports"))
    print_status_line("KB", str(KB_DIR))
    print_section_footer()
    console.print("  [bold green]> GhostTrace AI v3.0 initialized.[/bold green]\n")

# ── TRAIN ────────────────────────────────────────────────────────────

@app.command("train", help="Train anomaly model from system baseline.")
def cmd_train(duration: str = "5m", interval: int = 2):
    from ghosttrace.collectors.file_collector import init_file_collector, stop_file_collector
    from ghosttrace.features.feature_engine import extract_features, vectorize_features
    from ghosttrace.features.behavior_text import generate_behavior_text
    from ghosttrace.ml.anomaly_model import AnomalyModel

    print_banner()
    config = get_config()
    dur_sec = _parse_duration(duration)
    init_file_collector(config.get("monitored_paths", []))

    console.print(f"  [bold cyan]⏱  Training for {duration} · sampling every {interval}s[/bold cyan]\n")

    session = get_session()
    features_list = []
    start = time.time()
    snap_count = 0

    with Progress(
        SpinnerColumn("dots12"),
        TextColumn("[bold]{task.description}[/bold]"),
        BarColumn(bar_width=30),
        TextColumn("[cyan]{task.completed}/{task.total}[/cyan]"),
        console=console,
    ) as prog:
        total_snaps = max(1, dur_sec // interval)
        task = prog.add_task("Collecting snapshots", total=total_snaps)
        try:
            while time.time() - start < dur_sec:
                stats, procs, net, f_ev = _collect_once(config)
                fd = extract_features(stats, procs, net, f_ev)
                bt = generate_behavior_text(procs, net, f_ev, stats)
                fv = vectorize_features(fd)
                features_list.append(fv)
                session.add(TrainingSnapshot(
                    timestamp=datetime.now().isoformat(),
                    feature_json=json.dumps(fd), behavior_text=bt,
                ))
                session.commit()
                snap_count += 1
                prog.update(task, completed=snap_count)
                time.sleep(interval)
        except KeyboardInterrupt:
            console.print("\n  [yellow]⚠ Training interrupted.[/yellow]")

    stop_file_collector()
    session.close()

    if features_list:
        model = AnomalyModel(config.get("model_path"))
        model.train(features_list)
        model.save_model()
        print_section_header("Training Complete")
        print_status_line("Snapshots", str(snap_count), "green")
        print_status_line("Model", config.get("model_path"), "green")
        print_section_footer()
    else:
        console.print("  [red]✗ No data collected.[/red]")

# ── SCAN ─────────────────────────────────────────────────────────────

@app.command("scan", help="One-time system scan.")
@app.command("s", hidden=True)
def cmd_scan():
    from ghosttrace.ml.anomaly_model import AnomalyModel
    from ghosttrace.collectors.file_collector import init_file_collector, stop_file_collector

    config = get_config()
    model = AnomalyModel(config.get("model_path"))
    if not model.load_model():
        console.print("  [red]✗ No trained model. Run:[/red] [bold]python -m ghosttrace train --duration 1m[/bold]")
        return
    console.print()
    hex_dump_fake(3)
    scan_animation()
    init_file_collector(config.get("monitored_paths", []))
    time.sleep(0.5)
    session = get_session()
    _analyze(config, session, model)
    session.close()
    stop_file_collector()
    console.print("  [bold green]> Scan complete.[/bold green]\n")

# ── WATCH ────────────────────────────────────────────────────────────

@app.command("watch", help="Continuous monitoring mode.")
@app.command("w", hidden=True)
def cmd_watch(interval: int = 2):
    from ghosttrace.ml.anomaly_model import AnomalyModel
    from ghosttrace.collectors.file_collector import init_file_collector, stop_file_collector

    print_banner()
    config = get_config()
    model = AnomalyModel(config.get("model_path"))
    if not model.load_model():
        console.print("  [red]✗ No trained model. Run:[/red] [bold]python -m ghosttrace train --duration 1m[/bold]")
        return
    console.print(f"  [bold cyan]👁  Watch mode · {interval}s intervals · Ctrl+C to stop[/bold cyan]\n")
    init_file_collector(config.get("monitored_paths", []))
    session = get_session()
    try:
        while True:
            _analyze(config, session, model)
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n  [yellow]⚠ Watch mode stopped.[/yellow]")
    stop_file_collector()
    session.close()

# ── REPORT ───────────────────────────────────────────────────────────

@app.command("report", help="Generate HTML security report.")
@app.command("r", hidden=True)
def cmd_report():
    from ghosttrace.reports.report_generator import generate_html_report
    animated_spinner("Generating report…", 1.0)
    try:
        out = generate_html_report()
        console.print(f"  [bold green]✓ Report saved:[/bold green] {out}\n")
    except Exception as e:
        console.print(f"  [red]✗ Error: {e}[/red]")

# ── EXPLAIN ──────────────────────────────────────────────────────────

@app.command("explain", help="Explain an event by ID.")
@app.command("e", hidden=True)
def cmd_explain(event_id: int):
    session = get_session()
    event = session.query(Event).filter(Event.id == event_id).first()
    session.close()
    if not event:
        console.print(f"  [red]✗ Event {event_id} not found.[/red]")
        return
    console.print()
    print_event_card(event, detailed=True)

# ── ASK ──────────────────────────────────────────────────────────────

@app.command("ask", help="Ask the analyst engine a question.")
def cmd_ask(question: str):
    animated_spinner("Analyst engine processing…", 0.8)
    session = get_session()
    events = session.query(Event).order_by(Event.id.desc()).limit(100).all()
    session.close()
    q = question.lower()

    if any(w in q for w in ("riskiest", "high", "critical", "worst", "dangerous")):
        high = sorted([e for e in events if e.severity in ("HIGH","CRITICAL")], key=lambda x: x.ghost_score, reverse=True)
        if not high:
            console.print("  [dim]No high-risk events found.[/dim]"); return
        t = Table(title="Riskiest Events", border_style="red")
        t.add_column("ID", style="bold"); t.add_column("Score"); t.add_column("Severity"); t.add_column("Chain")
        for e in high[:10]:
            t.add_row(str(e.id), f"{e.ghost_score:.1f}", severity_badge(e.severity), e.process_chain or "")
        console.print(t)
    elif "event" in q:
        m = re.search(r'\d+', question)
        if m: cmd_explain(int(m.group()))
        else: console.print("  [dim]Could not parse event ID.[/dim]")
    elif "port" in q:
        pe = [e for e in events if e.open_ports and len(e.open_ports) > 2]
        for e in pe[:5]:
            console.print(f"  Event #{e.id}: ports {e.open_ports}")
        if not pe: console.print("  [dim]No unusual port events.[/dim]")
    elif any(w in q for w in ("summary", "status", "overview")):
        cmd_status()
    else:
        console.print("  [dim]Not enough evidence to answer. Try: riskiest, status, event N[/dim]")

# ── STATUS ───────────────────────────────────────────────────────────

@app.command("status", help="Show system & GhostTrace status overview.")
@app.command("st", hidden=True)
def cmd_status():
    import psutil
    session = get_session()
    total = session.query(Event).count()
    high = session.query(Event).filter(Event.severity.in_(["HIGH","CRITICAL"])).count()
    session.close()
    config = get_config()

    print_section_header("System Status")
    print_status_line("CPU", f"{psutil.cpu_percent():.1f}%")
    print_status_line("Memory", f"{psutil.virtual_memory().percent:.1f}%")
    print_status_line("Processes", str(len(psutil.pids())))
    print_section_footer()

    print_section_header("GhostTrace Status")
    model_exists = Path(config.get("model_path","")).expanduser().exists()
    print_status_line("Model", "[green]Trained[/green]" if model_exists else "[red]Not trained[/red]")
    print_status_line("Events", str(total))
    print_status_line("High Risk", str(high), "red" if high else "green")
    kb_exists = (KB_DIR / "faiss.index").exists()
    print_status_line("Knowledge Base", "[green]Built[/green]" if kb_exists else "[yellow]Not built[/yellow]")
    print_section_footer()

# ── HISTORY ──────────────────────────────────────────────────────────

@app.command("history", help="Browse past events.")
@app.command("h", hidden=True)
def cmd_history(limit: int = 20):
    session = get_session()
    events = session.query(Event).order_by(Event.id.desc()).limit(limit).all()
    session.close()
    if not events:
        console.print("  [dim]No events yet.[/dim]"); return
    t = Table(title="Event History", border_style="cyan")
    t.add_column("ID", style="bold"); t.add_column("Time"); t.add_column("Type")
    t.add_column("Score"); t.add_column("Severity"); t.add_column("Chain")
    for e in events:
        ts = e.timestamp[:19] if e.timestamp else ""
        t.add_row(str(e.id), ts, e.event_type or "", f"{e.ghost_score:.1f}", severity_badge(e.severity), e.process_chain or "")
    console.print(t)

# ── EXPORT ───────────────────────────────────────────────────────────

@app.command("export", help="Export events to JSON.")
def cmd_export(output: str = "ghosttrace_export.json"):
    session = get_session()
    events = session.query(Event).order_by(Event.id.desc()).all()
    session.close()
    data = []
    for e in events:
        data.append({
            "id": e.id, "timestamp": e.timestamp, "type": e.event_type,
            "process_chain": e.process_chain, "ghost_score": e.ghost_score,
            "severity": e.severity, "ml_score": e.ml_score,
            "rule_score": e.rule_score, "rag_score": e.rag_score,
            "rule_hits": e.rule_hits, "rag_matches": e.rag_matches,
            "explanation": e.explanation,
        })
    with open(output, "w") as f:
        json.dump(data, f, indent=2)
    console.print(f"  [green]✓ Exported {len(data)} events to {output}[/green]")

# ── DASHBOARD ────────────────────────────────────────────────────────

@app.command("dashboard", help="Live system monitoring dashboard.")
@app.command("dash", hidden=True)
def cmd_dashboard():
    import psutil
    import random
    from ghosttrace.collectors.process_collector import get_processes
    from ghosttrace.collectors.network_collector import get_network_connections

    console.print(Panel(
        "[bold cyan]GhostTrace Live Dashboard[/bold cyan] -- press [bold]Ctrl+C[/bold] to exit\n"
        "[dim]Real-time system telemetry and threat monitoring[/dim]",
        border_style="cyan",
    ))

    try:
        with Live(console=console, refresh_per_second=1) as live:
            tick = 0
            while True:
                tick += 1
                main_grid = Table.grid(padding=1)
                main_grid.add_column(ratio=1)
                main_grid.add_column(ratio=2)
                main_grid.add_column(ratio=2)

                cpu = psutil.cpu_percent(interval=0.1)
                mem = psutil.virtual_memory()
                disk = psutil.disk_usage("/")
                pcount = len(psutil.pids())
                try:
                    ncount = len(psutil.net_connections(kind="all"))
                except Exception:
                    ncount = 0
                boot = datetime.fromtimestamp(psutil.boot_time())
                uptime = datetime.now() - boot

                # ---- ASCII Panel ----
                ascii_art = ROSE_ASCII if tick % 10 < 5 else SKULL_ASCII
                art_color = "red" if tick % 10 < 5 else "magenta"
                ascii_panel = Panel(
                    f"[{art_color}]{ascii_art}[/{art_color}]\n\n[dim]GhostTrace AI[/dim]",
                    title="[bold]VISUALIZER[/bold]",
                    border_style="magenta",
                    expand=True,
                )

                # ---- System Panel ----
                sys_tbl = Table(title="[bold]SYSTEM MONITOR[/bold]", border_style="cyan", expand=True)
                sys_tbl.add_column("Metric", style="bold")
                sys_tbl.add_column("Value")
                sys_tbl.add_column("Graph", min_width=22)

                cpu_c = "green" if cpu < 50 else ("yellow" if cpu < 80 else "red")
                mem_c = "green" if mem.percent < 60 else ("yellow" if mem.percent < 85 else "red")
                disk_c = "green" if disk.percent < 70 else ("yellow" if disk.percent < 90 else "red")

                sys_tbl.add_row("CPU", f"[{cpu_c}]{cpu:.0f}%[/{cpu_c}]", f"[{cpu_c}]{'#' * int(cpu / 5)}{'.' * (20 - int(cpu / 5))}[/{cpu_c}]")
                sys_tbl.add_row("Memory", f"[{mem_c}]{mem.percent:.0f}%[/{mem_c}] ({mem.used // (1024**3)}G/{mem.total // (1024**3)}G)", f"[{mem_c}]{'#' * int(mem.percent / 5)}{'.' * (20 - int(mem.percent / 5))}[/{mem_c}]")
                sys_tbl.add_row("Disk", f"[{disk_c}]{disk.percent:.0f}%[/{disk_c}]", f"[{disk_c}]{'#' * int(disk.percent / 5)}{'.' * (20 - int(disk.percent / 5))}[/{disk_c}]")
                sys_tbl.add_row("Processes", str(pcount), "")
                sys_tbl.add_row("Net Conns", str(ncount), "")
                sys_tbl.add_row("Uptime", f"{uptime.days}d {uptime.seconds // 3600}h {(uptime.seconds % 3600) // 60}m", "")

                # ---- Top Processes Panel ----
                procs = get_processes()
                top_cpu = sorted(procs, key=lambda p: p.get("cpu_percent", 0), reverse=True)[:10]
                proc_tbl = Table(title="[bold]TOP PROCESSES[/bold]", border_style="blue", expand=True)
                proc_tbl.add_column("PID", style="dim")
                proc_tbl.add_column("Name", style="bold")
                proc_tbl.add_column("CPU%")
                proc_tbl.add_column("MEM%")
                proc_tbl.add_column("Parent", style="dim")
                for p in top_cpu:
                    c = p.get("cpu_percent", 0)
                    cc = "red" if c > 20 else ("yellow" if c > 5 else "white")
                    proc_tbl.add_row(
                        str(p.get("pid", "")),
                        p.get("name", "")[:18],
                        f"[{cc}]{c:.1f}[/{cc}]",
                        f"{p.get('memory_percent', 0):.1f}",
                        p.get("parent_name", "")[:15],
                    )

                # ---- Events Panel ----
                session = get_session()
                recent = session.query(Event).order_by(Event.id.desc()).limit(8).all()
                all_events = session.query(Event).order_by(Event.id.desc()).limit(50).all()
                total_events = session.query(Event).count()
                high_count = session.query(Event).filter(Event.severity.in_(["HIGH", "CRITICAL"])).count()
                session.close()

                evt_tbl = Table(title="[bold]RECENT ALERTS[/bold]", border_style="red", expand=True)
                evt_tbl.add_column("ID", style="bold")
                evt_tbl.add_column("Score")
                evt_tbl.add_column("Sev")
                evt_tbl.add_column("Chain")
                evt_tbl.add_column("Match", style="dim")
                for e in recent:
                    sc = e.ghost_score
                    sc_c = "green" if sc < 40 else ("yellow" if sc < 70 else ("#ff8800" if sc < 85 else "red"))
                    evt_tbl.add_row(
                        str(e.id),
                        f"[{sc_c}]{sc:.0f}[/{sc_c}]",
                        severity_badge(e.severity) if e.severity else "",
                        (e.process_chain or "")[:25],
                        (e.rag_matches or "").split("|")[0][:20] if e.rag_matches else "",
                    )

                # ---- Stats summary panel ----
                avg_score = sum(e.ghost_score for e in all_events) / max(1, len(all_events)) if all_events else 0
                peak_score = max((e.ghost_score for e in all_events), default=0)
                avg_c = "green" if avg_score < 40 else ("yellow" if avg_score < 70 else "red")
                pk_c = "green" if peak_score < 40 else ("yellow" if peak_score < 70 else "red")

                stats_tbl = Table(title="[bold]THREAT SUMMARY[/bold]", border_style="yellow", expand=True)
                stats_tbl.add_column("Metric", style="bold")
                stats_tbl.add_column("Value")
                stats_tbl.add_row("Total Events", str(total_events))
                stats_tbl.add_row("High/Critical", f"[red]{high_count}[/red]")
                stats_tbl.add_row("Avg Score", f"[{avg_c}]{avg_score:.1f}[/{avg_c}]")
                stats_tbl.add_row("Peak Score", f"[{pk_c}]{peak_score:.1f}[/{pk_c}]")

                # Heatmap row
                heatmap = ""
                for e in all_events[:40]:
                    s = e.ghost_score
                    if s < 40: heatmap += "[on green] [/on green]"
                    elif s < 70: heatmap += "[on yellow] [/on yellow]"
                    elif s < 85: heatmap += "[on #ff8800] [/on #ff8800]"
                    else: heatmap += "[on red] [/on red]"
                if heatmap:
                    stats_tbl.add_row("Heatmap", heatmap)

                # Status indicator
                blink = "[bold red]<< ACTIVE >>[/bold red]" if tick % 2 == 0 else "[red]<< ACTIVE >>[/red]"
                if high_count == 0:
                    blink = "[bold green]<< CLEAR >>[/bold green]"
                stats_tbl.add_row("Status", blink)

                col2 = Table.grid()
                col2.add_row(sys_tbl)
                col2.add_row(evt_tbl)

                col3 = Table.grid()
                col3.add_row(proc_tbl)
                col3.add_row(stats_tbl)

                main_grid.add_row(ascii_panel, col2, col3)

                ts = datetime.now().strftime("%H:%M:%S")
                live.update(Panel(
                    main_grid,
                    title=f"[bold]GHOSTTRACE COMMAND CENTER[/bold] [dim]{ts}[/dim]",
                    subtitle="[dim]Ctrl+C to exit[/dim]",
                    border_style="bright_cyan",
                ))
                time.sleep(1)
    except KeyboardInterrupt:
        console.print("\n  [yellow]Dashboard closed.[/yellow]")

# ── SIMULATE ─────────────────────────────────────────────────────────

@app.command("simulate", help="Run a safe threat simulation.")
@app.command("sim", hidden=True)
def cmd_simulate(scenario: str = typer.Argument("downloader")):
    from ghosttrace.simulation.simulator import run_simulation
    print_banner()
    matrix_rain(duration=0.5)
    run_simulation(scenario)

# ── KB ───────────────────────────────────────────────────────────────

kb_app = typer.Typer(help="Knowledge base management.")
app.add_typer(kb_app, name="kb")

@kb_app.command("build")
def cmd_kb_build():
    from ghosttrace.rag.knowledge_base import build_kb as _build_kb
    animated_spinner("Building knowledge base embeddings…", 1.0)
    try:
        count = _build_kb()
        console.print(f"  [bold green]✓ Built KB with {count} threat documents.[/bold green]")
    except Exception as e:
        console.print(f"  [red]✗ Error: {e}[/red]")

@kb_app.command("add")
def cmd_kb_add(file_path: str):
    src = Path(file_path)
    if not src.exists():
        console.print(f"  [red]✗ File not found: {file_path}[/red]"); return
    dst_dir = Path(__file__).parent / "rag" / "default_threat_docs"
    shutil.copy(src, dst_dir / src.name)
    console.print(f"  [green]✓ Added {src.name}. Rebuilding KB…[/green]")
    cmd_kb_build()

@kb_app.command("list")
def cmd_kb_list():
    docs_dir = Path(__file__).parent / "rag" / "default_threat_docs"
    t = Table(title="Knowledge Base Documents", border_style="yellow")
    t.add_column("Document"); t.add_column("Size")
    for f in sorted(docs_dir.glob("*.md")):
        t.add_row(f.stem.replace("_"," ").title(), f"{f.stat().st_size} bytes")
    console.print(t)

# ── CONFIG ───────────────────────────────────────────────────────────

config_app = typer.Typer(help="Configuration management.")
app.add_typer(config_app, name="config")

@config_app.command("show")
def cmd_config_show():
    cfg = get_config()
    t = Table(title="Configuration", border_style="cyan")
    t.add_column("Key"); t.add_column("Value")
    for k, v in cfg.items():
        t.add_row(k, str(v))
    console.print(t)

@config_app.command("set")
def cmd_config_set(key: str, value: str):
    cfg = get_config()
    if key not in cfg:
        console.print(f"  [red]Unknown key: {key}[/red]"); return
    old = cfg[key]
    if isinstance(old, int): cfg[key] = int(value)
    elif isinstance(old, float): cfg[key] = float(value)
    else: cfg[key] = value
    save_config(cfg)
    console.print(f"  [green]✓ {key} = {value}[/green]")

# ── PURGE ────────────────────────────────────────────────────────────

@app.command("purge", help="Delete all events from database.")
def cmd_purge(confirm: bool = typer.Option(False, "--yes", "-y")):
    if not confirm:
        console.print("  [yellow]! This will delete ALL events. Add --yes to confirm.[/yellow]"); return
    session = get_session()
    session.query(Event).delete()
    session.commit()
    session.close()
    console.print("  [green]> All events purged.[/green]")

# ── TIMELINE ─────────────────────────────────────────────────────────

@app.command("timeline", help="Visual event timeline.")
@app.command("tl", hidden=True)
def cmd_timeline(limit: int = 15):
    session = get_session()
    events = session.query(Event).order_by(Event.id.desc()).limit(limit).all()
    all_ev = session.query(Event).order_by(Event.id.desc()).limit(50).all()
    session.close()
    if not events:
        console.print("  [dim]No events yet.[/dim]"); return
    print_timeline(events, limit)
    if all_ev:
        print_score_heatmap(all_ev)

# ── TOP ──────────────────────────────────────────────────────────────

@app.command("top", help="Show top processes with risk indicators.")
def cmd_top(limit: int = 15):
    from ghosttrace.collectors.process_collector import get_processes
    procs = get_processes()
    top = sorted(procs, key=lambda p: p.get("cpu_percent", 0), reverse=True)[:limit]
    t = Table(title="[bold]Process Monitor[/bold]", border_style="magenta")
    t.add_column("PID", style="dim")
    t.add_column("Name", style="bold")
    t.add_column("CPU%")
    t.add_column("MEM%")
    t.add_column("Parent", style="dim")
    t.add_column("Risk", justify="center")
    risky_names = {"cmd.exe", "powershell.exe", "bash", "sh", "curl", "wget", "nc", "ncat", "python", "python3"}
    for p in top:
        name = p.get("name", "")
        c = p.get("cpu_percent", 0)
        cc = "red" if c > 30 else ("yellow" if c > 10 else "white")
        risk = "[red]![/red]" if name.lower() in risky_names else "[green].[/green]"
        t.add_row(
            str(p.get("pid", "")), name[:22],
            f"[{cc}]{c:.1f}[/{cc}]", f"{p.get('memory_percent', 0):.1f}",
            p.get("parent_name", "")[:18], risk,
        )
    console.print(t)
    console.print()
    print_section_header("Process Tree (Top Parents)")
    print_process_tree(procs, limit=8)
    print_section_footer()

# ── NETWORK ──────────────────────────────────────────────────────────

@app.command("network", help="Show active network connections.")
@app.command("net", hidden=True)
def cmd_network():
    from ghosttrace.collectors.network_collector import get_network_connections
    conns = get_network_connections()
    if not conns:
        console.print("  [dim]No active connections.[/dim]"); return
    print_network_map(conns, limit=20)
    # Port summary
    ports = {}
    for c in conns:
        lp = c.get("lport")
        if lp:
            ports[lp] = ports.get(lp, 0) + 1
    if ports:
        print_section_header("Open Port Summary")
        for port, cnt in sorted(ports.items(), key=lambda x: -x[1])[:10]:
            console.print(f"  [dim]|[/dim] Port [cyan]{port}[/cyan] : {cnt} connection(s)")
        print_section_footer()

# ── HUNT ─────────────────────────────────────────────────────────────

@app.command("hunt", help="Search events by keyword.")
def cmd_hunt(pattern: str, limit: int = 20):
    session = get_session()
    events = session.query(Event).order_by(Event.id.desc()).limit(500).all()
    session.close()
    pat = pattern.lower()
    matches = [e for e in events if
               pat in (e.process_chain or "").lower() or
               pat in (e.rule_hits or "").lower() or
               pat in (e.rag_matches or "").lower() or
               pat in (e.behavior_text or "").lower() or
               pat in (e.explanation or "").lower()]
    if not matches:
        console.print(f"  [dim]No events matching '{pattern}'.[/dim]"); return
    console.print(f"  [bold cyan]Found {len(matches)} events matching '{pattern}'[/bold cyan]\n")
    t = Table(title=f"Hunt Results: {pattern}", border_style="yellow")
    t.add_column("ID", style="bold"); t.add_column("Score"); t.add_column("Severity"); t.add_column("Chain"); t.add_column("Match Context", style="dim")
    for e in matches[:limit]:
        # Find which field matched
        ctx = ""
        for field in [e.rule_hits, e.rag_matches, e.process_chain]:
            if field and pat in field.lower():
                ctx = field[:35]; break
        t.add_row(str(e.id), f"{e.ghost_score:.1f}", severity_badge(e.severity), (e.process_chain or "")[:25], ctx)
    console.print(t)

# ── THREATS ──────────────────────────────────────────────────────────

@app.command("threats", help="MITRE ATT&CK style threat breakdown.")
def cmd_threats():
    session = get_session()
    events = session.query(Event).order_by(Event.id.desc()).limit(200).all()
    session.close()
    if not events:
        console.print("  [dim]No events to analyze.[/dim]"); return

    # Count rule hits
    rule_counts: dict[str, int] = {}
    rag_counts: dict[str, int] = {}
    for e in events:
        if e.rule_hits:
            for r in e.rule_hits.split("|"):
                r = r.strip().split(":")[0]
                rule_counts[r] = rule_counts.get(r, 0) + 1
        if e.rag_matches:
            for m in e.rag_matches.split("|"):
                m = m.strip()
                rag_counts[m] = rag_counts.get(m, 0) + 1

    console.print()
    t = Table(title="[bold]THREAT PATTERN BREAKDOWN[/bold]", border_style="red")
    t.add_column("Rule/Technique", style="bold")
    t.add_column("Hits", justify="right")
    t.add_column("Frequency")
    max_hits = max(rule_counts.values()) if rule_counts else 1
    for rule, cnt in sorted(rule_counts.items(), key=lambda x: -x[1]):
        bar_w = int(cnt / max_hits * 20)
        t.add_row(rule, str(cnt), f"[red]{'|' * bar_w}[/red][dim]{'.' * (20 - bar_w)}[/dim]")
    console.print(t)

    if rag_counts:
        console.print()
        t2 = Table(title="[bold]RAG THREAT MATCHES[/bold]", border_style="yellow")
        t2.add_column("Threat Pattern", style="bold")
        t2.add_column("Matches", justify="right")
        for m, cnt in sorted(rag_counts.items(), key=lambda x: -x[1]):
            t2.add_row(m, str(cnt))
        console.print(t2)

    # Severity distribution
    sev_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for e in events:
        if e.severity in sev_counts:
            sev_counts[e.severity] += 1
    console.print()
    t3 = Table(title="[bold]SEVERITY DISTRIBUTION[/bold]", border_style="cyan")
    t3.add_column("Level"); t3.add_column("Count", justify="right"); t3.add_column("Bar")
    max_s = max(sev_counts.values()) if any(sev_counts.values()) else 1
    for sev, cnt in sev_counts.items():
        bar_w = int(cnt / max_s * 25)
        c = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "#ff8800", "CRITICAL": "red"}[sev]
        t3.add_row(severity_badge(sev), str(cnt), f"[{c}]{'#' * bar_w}[/{c}]")
    console.print(t3)

if __name__ == "__main__":
    app()

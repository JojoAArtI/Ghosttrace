import typer
import time
import json
import shutil
from pathlib import Path
from datetime import datetime
from rich.panel import Panel
from rich.table import Table
from ghosttrace.utils.logging import console
from ghosttrace.utils.paths import init_paths, MODELS_DIR, KB_DIR
from ghosttrace.config import save_config, get_config, DEFAULT_CONFIG
from ghosttrace.database import init_db, get_session
from ghosttrace.models import Event, TrainingSnapshot
from ghosttrace.collectors.process_collector import get_processes
from ghosttrace.collectors.network_collector import get_network_connections
from ghosttrace.collectors.system_collector import get_system_stats
from ghosttrace.collectors.file_collector import init_file_collector, get_file_events, stop_file_collector
from ghosttrace.features.feature_engine import extract_features, vectorize_features
from ghosttrace.features.behavior_text import generate_behavior_text
from ghosttrace.ml.anomaly_model import AnomalyModel
from ghosttrace.ml.scoring import calculate_ghost_score, get_severity
from ghosttrace.rules.rule_engine import evaluate_rules
from ghosttrace.rag.knowledge_base import build_kb
from ghosttrace.rag.retriever import retrieve_similar
from ghosttrace.reports.report_generator import generate_html_report
from ghosttrace.simulation.simulator import run_simulation

app = typer.Typer(help="GhostTrace AI - ML + RAG System Behavior Analysis")

def _parse_duration(duration_str: str) -> int:
    if duration_str.endswith("s"):
        return int(duration_str[:-1])
    elif duration_str.endswith("m"):
        return int(duration_str[:-1]) * 60
    elif duration_str.endswith("h"):
        return int(duration_str[:-1]) * 3600
    return int(duration_str)

def _collect_once(config):
    stats = get_system_stats()
    procs = get_processes()
    net = get_network_connections()
    file_count = get_file_events()
    return stats, procs, net, file_count

@app.command()
def init():
    """Initialize GhostTrace local config, database, model directory."""
    init_paths()
    save_config(DEFAULT_CONFIG)
    init_db()
    console.print("[bold green]Successfully initialized GhostTrace AI environment.[/bold green]")
    console.print("Created ~/.ghosttrace/ directory with config, database, and models folder.")

@app.command()
def train(duration: str = "5m", interval: int = 2):
    """Collect system telemetry for a fixed duration and train a normal-behavior anomaly model."""
    config = get_config()
    dur_sec = _parse_duration(duration)
    
    console.print(f"[bold cyan]Training mode starting... Duration: {duration}, Interval: {interval}s[/bold cyan]")
    
    init_file_collector(config.get("monitored_paths", ["/tmp"]))
    
    session = get_session()
    features_list = []
    
    start_time = time.time()
    snapshots = 0
    
    try:
        while time.time() - start_time < dur_sec:
            stats, procs, net, f_events = _collect_once(config)
            
            f_dict = extract_features(stats, procs, net, f_events)
            b_text = generate_behavior_text(procs, net, f_events, stats)
            
            f_vec = vectorize_features(f_dict)
            features_list.append(f_vec)
            
            snap = TrainingSnapshot(
                timestamp=datetime.now().isoformat(),
                feature_json=json.dumps(f_dict),
                behavior_text=b_text
            )
            session.add(snap)
            session.commit()
            
            snapshots += 1
            time.sleep(interval)
            
    except KeyboardInterrupt:
        console.print("[yellow]Training interrupted by user.[/yellow]")
        
    stop_file_collector()
    session.close()
    
    if len(features_list) > 0:
        model = AnomalyModel(config.get("model_path"))
        model.train(features_list)
        model.save_model()
        
        console.print(f"[bold green]Training complete![/bold green] Collected {snapshots} snapshots.")
        console.print(f"Model saved to {config.get('model_path')}")
    else:
        console.print("[red]No data collected. Model not trained.[/red]")

def _analyze_and_alert(config, session, model):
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
    
    chain_str = ""
    if procs:
        chain_str = f"{procs[0].get('parent_name','')} -> {procs[0].get('name','')}"

    top_rag = rag_matches[0]['title'] if rag_matches else "None"
    
    explanation = f"This event was flagged because the behavior differed from the learned baseline. " \
                  f"The ML model assigned an anomaly score of {ml_score:.1f}. " \
                  f"The rule engine matched {len(hits)} rules. " \
                  f"The closest retrieved threat pattern was {top_rag}."
                  
    event = Event(
        timestamp=datetime.now().isoformat(),
        event_type="scan",
        process_name=procs[0].get('name','') if procs else "",
        parent_process_name=procs[0].get('parent_name','') if procs else "",
        process_chain=chain_str,
        cpu_percent=stats.get('cpu_percent'),
        memory_percent=stats.get('memory_percent'),
        network_connections=stats.get('network_connection_count'),
        open_ports=json.dumps(list(set([c.get('lport') for c in net if c.get('lport')]))),
        file_activity_count=f_events,
        behavior_text=b_text,
        ml_score=ml_score,
        rule_score=rule_score,
        rag_score=rag_score,
        ghost_score=ghost_score,
        severity=severity,
        rule_hits="|".join(hits),
        rag_matches="|".join([m['title'] for m in rag_matches]),
        explanation=explanation,
        raw_json=json.dumps(f_dict)
    )
    
    session.add(event)
    session.commit()
    
    threshold = config.get("anomaly_threshold", 70)
    if ghost_score >= threshold:
        p = Panel(
            f"Process Chain: {chain_str}\n"
            f"GhostScore: {ghost_score:.1f}/100 ({severity})\n\n"
            f"[bold]ML Finding:[/bold] Anomaly score {ml_score:.1f}\n"
            f"[bold]Rule Finding:[/bold] {', '.join(hits) if hits else 'None'}\n"
            f"[bold]RAG Finding:[/bold] {top_rag}\n\n"
            f"[bold]Why this matters:[/bold] {explanation}",
            title="🚨 GhostTrace AI Alert",
            border_style="red"
        )
        console.print(p)

@app.command()
def watch(interval: int = 2):
    """Continuously monitor system activity and alert on anomalies."""
    config = get_config()
    model = AnomalyModel(config.get("model_path"))
    if not model.load_model():
        console.print("[red]No trained model found. Run 'ghosttrace train --duration 5m' first.[/red]")
        return
        
    console.print(f"[bold cyan]Watch mode starting... Interval: {interval}s[/bold cyan]")
    init_file_collector(config.get("monitored_paths", ["/tmp"]))
    session = get_session()
    
    try:
        while True:
            _analyze_and_alert(config, session, model)
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("[yellow]Watch mode stopped.[/yellow]")
    
    stop_file_collector()
    session.close()

@app.command()
def scan():
    """Run a one-time system scan."""
    config = get_config()
    model = AnomalyModel(config.get("model_path"))
    if not model.load_model():
        console.print("[red]No trained model found. Run 'ghosttrace train --duration 5m' first.[/red]")
        return
        
    console.print("[bold cyan]Running one-time scan...[/bold cyan]")
    init_file_collector(config.get("monitored_paths", ["/tmp"]))
    # Give collector a moment
    time.sleep(0.5)
    
    session = get_session()
    _analyze_and_alert(config, session, model)
    session.close()
    stop_file_collector()
    
    console.print("[bold green]Scan complete![/bold green]")

@app.command()
def report():
    """Generate an HTML report from recent alerts."""
    try:
        out_path = generate_html_report()
        console.print(f"[bold green]Report generated successfully at:[/bold green] {out_path}")
    except Exception as e:
        console.print(f"[red]Error generating report: {e}[/red]")

@app.command()
def explain(event_id: int):
    """Explain a saved event again using stored event data and RAG."""
    session = get_session()
    event = session.query(Event).filter(Event.id == event_id).first()
    session.close()
    
    if not event:
        console.print(f"[red]Event {event_id} not found.[/red]")
        return
        
    p = Panel(
        f"Process Chain: {event.process_chain}\n"
        f"GhostScore: {event.ghost_score:.1f}/100 ({event.severity})\n\n"
        f"ML Score: {event.ml_score:.1f}\n"
        f"Rule Hits: {event.rule_hits}\n"
        f"RAG Matches: {event.rag_matches}\n\n"
        f"[bold]Explanation:[/bold]\n{event.explanation}",
        title=f"GhostTrace AI Event Explanation (ID: {event_id})",
        border_style="blue"
    )
    console.print(p)

@app.command()
def ask(question: str):
    """Simple local analyst question-answer mode over stored events and threat docs."""
    console.print(f"[bold cyan]Analyst Engine Processing...[/bold cyan]")
    
    session = get_session()
    events = session.query(Event).order_by(Event.id.desc()).limit(100).all()
    session.close()
    
    q_low = question.lower()
    
    if "riskiest" in q_low or "high" in q_low or "critical" in q_low:
        high_events = [e for e in events if e.severity in ["HIGH", "CRITICAL"]]
        if not high_events:
            console.print("No high risk events found today.")
            return
            
        t = Table(title="Riskiest Events")
        t.add_column("ID")
        t.add_column("Score")
        t.add_column("Chain")
        
        for e in sorted(high_events, key=lambda x: x.ghost_score, reverse=True)[:5]:
            t.add_row(str(e.id), f"{e.ghost_score:.1f}", e.process_chain)
        console.print(t)
        
    elif "why was event" in q_low or "explain event" in q_low:
        # Extract ID
        import re
        match = re.search(r'\d+', question)
        if match:
            explain(int(match.group()))
        else:
            console.print("Could not parse event ID from question.")
            
    elif "port" in q_low:
        port_events = [e for e in events if e.open_ports and len(e.open_ports) > 2]
        if not port_events:
            console.print("No events with unusual open ports found.")
        else:
            for e in port_events[:5]:
                console.print(f"Event {e.id} opened ports: {e.open_ports}")
    else:
        console.print("I don't have enough evidence to answer that specific question clearly based on local data.")

kb_app = typer.Typer(help="Manage knowledge base")
app.add_typer(kb_app, name="kb")

@kb_app.command("build")
def kb_build():
    """Build vector index for default threat docs."""
    console.print("Building Knowledge Base...")
    try:
        count = build_kb()
        console.print(f"[bold green]Successfully built KB with {count} documents.[/bold green]")
    except Exception as e:
        console.print(f"[red]Error building KB: {e}[/red]")

@kb_app.command("add")
def kb_add(file_path: str):
    """Add a custom markdown threat note to the local knowledge base."""
    src = Path(file_path)
    if not src.exists():
        console.print(f"[red]File {file_path} does not exist.[/red]")
        return
        
    dst_dir = KB_DIR.parent / "ghosttrace" / "rag" / "default_threat_docs"
    # Fallback if package structure is different
    if not dst_dir.exists():
        dst_dir = Path(__file__).parent / "rag" / "default_threat_docs"
        
    dst = dst_dir / src.name
    shutil.copy(src, dst)
    console.print(f"Copied {src.name} to docs directory.")
    kb_build()

@app.command()
def simulate(scenario: str):
    """Run a safe simulation."""
    run_simulation(scenario)

if __name__ == "__main__":
    app()

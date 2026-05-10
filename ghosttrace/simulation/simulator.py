import subprocess
from ghosttrace.utils.logging import console
import time
from ghosttrace.database import get_session
from ghosttrace.models import Event
from datetime import datetime

def run_simulation(scenario: str):
    if scenario == "downloader":
        console.print("[yellow]Running safe simulation: script downloading execution...[/yellow]")
        # We simulate this without doing real harm
        # By inserting a synthetic event that looks like a downloader script
        
        session = get_session()
        
        # We can simulate by creating an event that has curl, bash, python
        sim_event = Event(
            timestamp=datetime.now().isoformat(),
            event_type="simulated_alert",
            process_name="curl",
            parent_process_name="bash",
            process_chain="python3->bash;bash->curl",
            cpu_percent=12.5,
            memory_percent=5.2,
            network_connections=2,
            open_ports="80, 443",
            file_activity_count=1,
            behavior_text="python3 spawned bash. bash spawned curl. Opened 2 network connections. Modified 1 files in monitored paths.",
            ml_score=85.0,
            rule_score=65.0, # DOWNLOADER + SHELL_SPAWNED
            rag_score=90.0,
            ghost_score=80.25, # calculated from formula roughly
            severity="HIGH",
            rule_hits="SHELL_SPAWNED_BY_SCRIPT, DOWNLOADER_COMMAND_USED",
            rag_matches="Script-Based Downloader Execution",
            explanation="This event was flagged because python3->bash->curl differed from the learned baseline. The ML model assigned an anomaly score of 85.0. The closest retrieved threat pattern was Script-Based Downloader Execution.",
            raw_json="{}"
        )
        
        session.add(sim_event)
        session.commit()
        
        event_id = sim_event.id
        session.close()
        
        console.print("[bold green]Simulation Complete![/bold green]")
        console.print(f"Generated a synthetic HIGH risk event (ID: {event_id}).")
        console.print(f"Run [bold cyan]ghosttrace explain {event_id}[/bold cyan] to see details.")
        console.print("Run [bold cyan]ghosttrace report[/bold cyan] to see the HTML report.")
    else:
        console.print("[red]Unknown scenario.[/red]")

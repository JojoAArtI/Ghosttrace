"""Safe threat simulations — generates synthetic events without any real harm."""
import time
import random
from datetime import datetime
from ghosttrace.utils.logging import (
    console, animated_spinner, threat_gauge, severity_badge,
    print_event_card, print_section_header, print_section_footer, print_status_line
)
from ghosttrace.database import get_session
from ghosttrace.models import Event

SCENARIOS = {
    "downloader": {
        "label": "Script-Based Downloader Execution",
        "process_name": "curl",
        "parent": "bash",
        "chain": "python3→bash→curl",
        "behavior": "python3 spawned bash. bash spawned curl. Opened 2 external network connections on port 443. Downloaded file to /tmp/payload.bin.",
        "ml": 85.0, "rule": 65.0, "rag": 90.0,
        "rule_hits": "SHELL_SPAWNED_BY_SCRIPT|DOWNLOADER_COMMAND_USED|TEMP_DIRECTORY_WRITE",
        "rag_match": "Script-Based Downloader Execution",
        "severity": "HIGH",
    },
    "reverse_shell": {
        "label": "Reverse Shell Connection",
        "process_name": "bash",
        "parent": "python3",
        "chain": "python3→bash→nc",
        "behavior": "python3 spawned bash which opened an outbound TCP connection to 192.168.1.99:4444. Interactive shell session detected on non-standard port.",
        "ml": 92.0, "rule": 75.0, "rag": 95.0,
        "rule_hits": "SHELL_SPAWNED_BY_SCRIPT|UNUSUAL_PORT|OUTBOUND_SHELL_CONNECTION",
        "rag_match": "Reverse Shell Behavior",
        "severity": "CRITICAL",
    },
    "privesc": {
        "label": "Privilege Escalation Attempt",
        "process_name": "sudo",
        "parent": "bash",
        "chain": "python3→bash→sudo→passwd",
        "behavior": "Script process escalated to root via sudo. Attempted to modify /etc/shadow. Suspicious permission change on system binary.",
        "ml": 88.0, "rule": 80.0, "rag": 85.0,
        "rule_hits": "SHELL_SPAWNED_BY_SCRIPT|PRIVILEGE_ESCALATION|SENSITIVE_FILE_ACCESS",
        "rag_match": "Privilege Escalation Attempt",
        "severity": "CRITICAL",
    },
    "persistence": {
        "label": "Persistence Mechanism Install",
        "process_name": "crontab",
        "parent": "bash",
        "chain": "python3→bash→crontab",
        "behavior": "Script modified crontab to add a recurring task. New entry downloads and executes a script every 5 minutes from a remote URL.",
        "ml": 78.0, "rule": 70.0, "rag": 88.0,
        "rule_hits": "SHELL_SPAWNED_BY_SCRIPT|PERSISTENCE_MECHANISM|SCHEDULED_TASK_CREATION",
        "rag_match": "Persistence Behavior",
        "severity": "HIGH",
    },
    "exfiltration": {
        "label": "Data Exfiltration via DNS",
        "process_name": "nslookup",
        "parent": "powershell.exe",
        "chain": "cmd.exe→powershell.exe→nslookup",
        "behavior": "PowerShell spawned nslookup with encoded subdomain queries. High volume of DNS requests to unusual TLD. Possible DNS tunneling for data exfiltration.",
        "ml": 90.0, "rule": 60.0, "rag": 80.0,
        "rule_hits": "UNUSUAL_DNS_VOLUME|ENCODED_SUBDOMAIN|SHELL_SPAWNED_BY_SCRIPT",
        "rag_match": "Suspicious Network Activity",
        "severity": "CRITICAL",
    },
    "credential_access": {
        "label": "Credential Harvesting",
        "process_name": "mimikatz.exe",
        "parent": "cmd.exe",
        "chain": "explorer.exe→cmd.exe→mimikatz.exe",
        "behavior": "Command prompt launched credential dumping tool. Process attempted to access LSASS memory and read Windows credential store.",
        "ml": 95.0, "rule": 85.0, "rag": 92.0,
        "rule_hits": "KNOWN_ATTACK_TOOL|CREDENTIAL_ACCESS|LSASS_MEMORY_READ",
        "rag_match": "Credential Access Behavior",
        "severity": "CRITICAL",
    },
}


def _create_event(sc: dict) -> Event:
    from ghosttrace.ml.scoring import calculate_ghost_score
    ghost = calculate_ghost_score(sc["ml"], sc["rule"], sc["rag"])
    return Event(
        timestamp=datetime.now().isoformat(),
        event_type="simulated_alert",
        process_name=sc["process_name"],
        parent_process_name=sc["parent"],
        process_chain=sc["chain"],
        cpu_percent=round(random.uniform(5, 30), 1),
        memory_percent=round(random.uniform(2, 15), 1),
        network_connections=random.randint(1, 5),
        open_ports="443, 80" if "network" in sc["behavior"].lower() or "connection" in sc["behavior"].lower() else "",
        file_activity_count=random.randint(0, 3),
        behavior_text=sc["behavior"],
        ml_score=sc["ml"],
        rule_score=sc["rule"],
        rag_score=sc["rag"],
        ghost_score=ghost,
        severity=sc["severity"],
        rule_hits=sc["rule_hits"],
        rag_matches=sc["rag_match"],
        explanation=(
            f"SIMULATED: {sc['label']}. "
            f"Process chain {sc['chain']} exhibits behavior consistent with known threat pattern. "
            f"ML anomaly score: {sc['ml']:.0f}. Matched rules: {sc['rule_hits'].replace('|', ', ')}. "
            f"Closest RAG pattern: {sc['rag_match']}."
        ),
        raw_json="{}",
    )


def run_simulation(scenario: str):
    if scenario == "all":
        console.print("\n  [bold yellow]⚡ Running ALL simulation scenarios…[/bold yellow]\n")
        for name in SCENARIOS:
            _run_single(name)
        return

    if scenario == "list":
        from rich.table import Table
        t = Table(title="🎭 Available Simulations", border_style="magenta")
        t.add_column("Scenario", style="bold cyan")
        t.add_column("Description")
        t.add_column("Severity")
        for name, sc in SCENARIOS.items():
            t.add_row(name, sc["label"], severity_badge(sc["severity"]))
        console.print(t)
        console.print("\n  [dim]Usage: python -m ghosttrace simulate <scenario>[/dim]")
        console.print("  [dim]       python -m ghosttrace simulate all[/dim]\n")
        return

    if scenario not in SCENARIOS:
        console.print(f"  [red]✗ Unknown scenario: '{scenario}'[/red]")
        console.print(f"  [dim]Available: {', '.join(SCENARIOS.keys())}, all, list[/dim]")
        return

    _run_single(scenario)


def _run_single(scenario: str):
    sc = SCENARIOS[scenario]
    console.print(f"\n  [bold yellow]⚡ Simulating:[/bold yellow] [bold]{sc['label']}[/bold]")
    console.print(f"  [dim]This is a safe simulation. No real harm is done.[/dim]\n")

    animated_spinner(f"Generating {scenario} event…", 1.0)

    session = get_session()
    event = _create_event(sc)
    session.add(event)
    session.commit()
    eid = event.id
    session.close()

    # Reload for display
    session = get_session()
    event = session.query(Event).filter(Event.id == eid).first()
    session.close()

    print_event_card(event, detailed=True)

    console.print(f"\n  [bold green]✓ Simulation complete![/bold green] Event ID: [bold cyan]{eid}[/bold cyan]")
    console.print(f"  [dim]Run:[/dim] python -m ghosttrace explain {eid}")
    console.print(f"  [dim]Run:[/dim] python -m ghosttrace report\n")

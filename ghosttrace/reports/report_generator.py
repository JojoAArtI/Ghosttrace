import os
from jinja2 import Environment, FileSystemLoader
from ghosttrace.utils.paths import REPORTS_DIR
from ghosttrace.database import get_session
from ghosttrace.models import Event

def generate_html_report():
    session = get_session()
    events = session.query(Event).order_by(Event.id.desc()).limit(100).all()
    session.close()
    
    total_events = len(events)
    high_risk_events = len([e for e in events if e.severity in ["HIGH", "CRITICAL"]])
    avg_score = sum([e.ghost_score for e in events]) / max(1, total_events)
    
    # Template path
    templates_dir = os.path.join(os.path.dirname(__file__), "templates")
    env = Environment(loader=FileSystemLoader(templates_dir))
    
    template = env.get_template("report.html")
    
    html_out = template.render(
        total_events=total_events,
        high_risk_events=high_risk_events,
        avg_score=f"{avg_score:.2f}",
        events=events
    )
    
    out_path = REPORTS_DIR / "ghosttrace-report.html"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_out)
        
    return str(out_path)

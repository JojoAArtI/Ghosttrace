import os
from datetime import datetime
from jinja2 import Environment, FileSystemLoader
from ghosttrace.utils.paths import REPORTS_DIR
from ghosttrace.database import get_session
from ghosttrace.models import Event


def generate_html_report():
    session = get_session()
    events = session.query(Event).order_by(Event.id.desc()).limit(100).all()
    session.close()

    total = len(events)
    high_risk = len([e for e in events if e.severity in ("HIGH", "CRITICAL")])
    avg = sum(e.ghost_score for e in events) / max(1, total)
    peak = max((e.ghost_score for e in events), default=0)

    templates_dir = os.path.join(os.path.dirname(__file__), "templates")
    env = Environment(loader=FileSystemLoader(templates_dir))
    template = env.get_template("report.html")

    html = template.render(
        total_events=total,
        high_risk_events=high_risk,
        avg_score=f"{avg:.1f}",
        max_score=f"{peak:.1f}",
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        events=events,
    )

    out_path = REPORTS_DIR / "ghosttrace-report.html"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)

    return str(out_path)

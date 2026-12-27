"""Check how the run was started and which gates were asked for."""
import json, re
from common import E, GATES, clean, output


def plan():
    if E("GITHUB_EVENT_NAME") != "workflow_dispatch":
        raise SystemExit("::error::This scan starts by hand only (workflow_dispatch). Remove the other triggers from the calling workflow.")
    asked = [w for w in re.split(r"[\s,;]+", (E("GATES") or "all").lower()) if w]
    unknown = [w for w in asked if w not in GATES and w != "all"]
    if unknown or not asked:
        raise SystemExit(f"::error::Unknown gate: {clean(', '.join(unknown)) or '(empty)'}. Use all, or one or more of: "
                         + ", ".join(GATES) + ".")
    picked = list(GATES) if "all" in asked else [g for g in GATES if g in asked]
    print("Gates to run: " + ", ".join(picked))
    output("gates", json.dumps(picked))
    output("matrix", json.dumps([{"gate": g, "title": GATES[g][0]} for g in picked]))

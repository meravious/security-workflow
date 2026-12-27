"""Write the summary page of the run from our SARIF reports of the gates."""
import glob, json, os
from common import E, GATES, clean
from sarif import load


def report():
    picked = json.loads(E("PICKED"))
    data, broken = {}, []
    for g in picked:
        files = glob.glob(f"{E('RESULTS', 'results')}/**/{g}.sarif.json", recursive=True)
        if files:
            data[g] = load(files[0])
        else:
            broken.append(g)
    lines = [f"# Security baseline scan: {clean(E('GITHUB_REPOSITORY'))}", "", f"Rules: {E('RULES')}.", "", "Full report, in the artifact of this run, one folder per gate: `<gate>.sarif.json` (this list) and `<gate>.raw.sarif.json` (all that the tools reported).", ""]
    if data:
        d = next(iter(data.values()))
        lines += [f"Scanned: branch `{clean(d['scope']['branch'])}`, {d['scope']['commits']} commits. No other branch, tag or pull request. "
                  f"\"In code now\" means commit `{d['commit'][:7]}`. \"History only\" means an older version on that branch.", ""]
    lines += ["| Gate | Control | In code now | History only | Result |", "|---|---|---|---|---|"]
    for g in picked:
        title, controls = GATES[g]
        for c, name in controls.items():
            label = f"| {title} | {c} {name} |"
            if g in broken:
                lines.append(f"{label} - | - | **ERROR**, see the job log |")
                continue
            mine = [f for f in data[g]["findings"] if f["control"] == c]
            n = sum(f["where"] == "now" for f in mine)
            part = any(c in x["controls"] for x in data[g]["gaps"])
            if (g, c) == ("sca", "C-03"):
                sbom = data[g]["scope"]["sbom"]
                lines.append(f"{label} {sbom} packages | - | {'SBOM written' if sbom else 'No package found'}{', incomplete' if part else ''} |")
                continue
            live = sum(bool(f.get("live")) for f in mine)
            result = f"**{len(mine)} found**" + (f", {live} LIVE" if live else "") if mine else "None found"
            lines.append(f"{label} {n} | {len(mine) - n} | {result}{', incomplete' if part else ''} |")
    gaps = [(g, x["text"]) for g in data for x in data[g]["gaps"]]
    if gaps:
        lines += ["", "## Not covered", "No finding here does not mean no problem.", ""] + [f"- {GATES[g][0]}: {t}" for g, t in gaps]
    for g, d in data.items():
        for where, name in (("now", "in code now"), ("history", "history only")):
            mine = [f for f in d["findings"] if f["where"] == where]
            if mine:
                lines += ["", f"## {GATES[g][0]}, {name}: {len(mine)}", "", "| Control | Where | Rule | Detail | First commit |", "|---|---|---|---|---|"]
            for f in mine[:100]:
                spot = clean(f["file"]) + (f":{f['line']}" if f.get("line") else "")
                lines.append(f"| {GATES[g][1][f['control']]} | [{spot}]({f['link']}) | {clean(f['rule'])} | {clean(f['detail'])} | {f['commit'][:7]} {f['date']} |")
            if len(mine) > 100:
                lines.append(f"\n{len(mine) - 100} more in `{g}.sarif.json`.")
    body = "\n".join(lines) + "\n"
    with open("summary.md", "w") as fh:
        fh.write(body)
    with open(E("GITHUB_STEP_SUMMARY", os.devnull), "a") as fh:   # GitHub drops a summary over 1 MiB
        fh.write(body if len(body.encode()) < 1_000_000 else body.encode()[:900_000].decode("utf-8", "ignore").rsplit("\n", 1)[0] + "\n\nCut here. The full list is in the SARIF files.\n")
    print(body)
    for g, t in gaps:
        print(f"::warning title={GATES[g][0]} not covered::{t}")
    if broken:
        raise SystemExit("::error::No result from " + ", ".join(broken))

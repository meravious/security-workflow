"""The two reports of a gate, both SARIF 2.1.0: <gate>.sarif.json (our controls) and <gate>.raw.sarif.json (all that the tools reported)."""
import glob, json, os, urllib.parse
from common import E, GATES, OUT, RAW, gap

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
CODE = ("snippet", "contextRegion", "fixes")   # lines of code: they can hold a secret value


def quote(path):
    return urllib.parse.quote(path.encode("utf-8", "surrogateescape"))


def link(sha, path, line=0):
    return f"{E('GITHUB_SERVER_URL')}/{E('GITHUB_REPOSITORY')}/blob/{sha}/{quote(path)}" + (f"#L{line}" if line else "")


def location(path, line=0, end=0):
    region = {"region": {"startLine": line, "endLine": max(line, end)}} if line else {}
    return [{"physicalLocation": {"artifactLocation": {"uri": quote(path)}, **region}}]


def write(name, runs):
    with open(f"{OUT}/{name}.sarif.json", "w") as fh:
        json.dump({"$schema": SCHEMA, "version": "2.1.0", "runs": runs}, fh, indent=1)


def tool_report(name, results):
    """For a tool that writes no SARIF itself."""
    rules = sorted({r["ruleId"] for r in results})
    with open(f"{RAW}/{name.lower()}.sarif", "w") as fh:
        json.dump({"runs": [{"tool": {"driver": {"name": name, "rules": [{"id": r} for r in rules]}}, "results": results}]}, fh)


def raw_runs(gate, commit, spot, about):
    """The SARIF of each tool run, with the paths of the repository instead of the scanner's folders, and without code."""
    def tidy(x):
        if isinstance(x, list):
            return [tidy(v) for v in x]
        if not isinstance(x, dict):
            return x
        x = {k: tidy(v) for k, v in x.items() if k not in CODE}
        if "artifactLocation" in x:
            at = x["artifactLocation"]
            at.pop("uriBaseId", None)
            path = urllib.parse.unquote(at.get("uri", ""), errors="surrogateescape")
            if path.startswith(("now/", "past/")):
                at["uri"] = quote(spot(path)["file"])
        return x

    runs = []
    for p in sorted(glob.glob(f"{RAW}/*.sarif")):
        name = os.path.basename(p).removesuffix(".sarif")
        with open(p) as fh:
            tool_runs = json.load(fh)["runs"]
        for r in tool_runs:
            r.pop("originalUriBaseIds", None)
            for one in r["results"]:
                first = ((one.get("locations") or [{}])[0]).get("physicalLocation") or {}
                path = urllib.parse.unquote((first.get("artifactLocation") or {}).get("uri", ""), errors="surrogateescape")
                if path.startswith(("now/", "past/")):   # say which version of the file it is
                    at = spot(path)
                    one["message"]["text"] = one["message"]["text"].replace(path, at["file"])
                    for place in one["locations"]:
                        if "message" in place:
                            place["message"]["text"] = place["message"]["text"].replace(path, at["file"])
                    one["properties"] = dict(one.get("properties") or {}, where=at["where"], commit=at["commit"], date=at["date"])
                    one["hostedViewerUri"] = link(commit if at["where"] == "now" else at["commit"], at["file"], (first.get("region") or {}).get("startLine", 0))
            r = tidy(r)
            r["automationDetails"] = {"id": f"{gate}/{name}"}
            if name in about:
                r["properties"] = dict(r.get("properties") or {}, scanned=about[name])
            runs.append(r)
    return runs


def save(gate, findings, gaps, scope, spot=None, about={}):
    os.makedirs(OUT, exist_ok=True)
    findings.sort(key=lambda f: (f["where"] != "now", f["control"], not f.get("live"), f["file"], f.get("line", 0)))
    title, names = GATES[gate]
    commit = scope.pop("commit")
    if not_fetched := scope.pop("not_fetched"):
        gaps = gaps + [gap(list(names), f"Not fetched, so not scanned: {not_fetched}")]
    count = lambda c, now: sum(f["control"] == c and (f["where"] == "now") == now for f in findings)
    rules = [{"id": c, "name": name, "shortDescription": {"text": name}, "properties": {"in_code_now": count(c, True), "history_only": count(c, False)}} for c, name in names.items()]
    results = []
    for f in findings:
        now, line = f["where"] == "now", f.get("line") or 0
        facts = {k: f[k] for k in ("where", "rule", "detail", "commit", "date", "versions", "live") if k in f}
        results.append({
            "ruleId": f["control"], "ruleIndex": list(names).index(f["control"]), "level": "error" if now or f.get("live") else "warning",
            "message": {"text": f"{names[f['control']]}. {f['rule']}: {f['detail']}. {'In code now' if now else 'History only'}, first commit {f['commit'][:7]} ({f['date']})"},
            "locations": location(f["file"], line),   # secrets: the line is the one in the first commit, so the link has none
            "hostedViewerUri": link(commit if now else f["commit"], f["file"], 0 if gate == "secrets" else line), "properties": facts})
    notes = [{"level": "warning", "message": {"text": g["text"]}, "properties": {"controls": g["controls"]}} for g in gaps]
    write(gate, [{
        "tool": {"driver": {"name": f"Security baseline scan: {title}", "rules": rules}}, "automationDetails": {"id": f"{gate}/baseline"},
        "versionControlProvenance": [{"repositoryUri": f"{E('GITHUB_SERVER_URL')}/{E('GITHUB_REPOSITORY')}", "revisionId": commit, "branch": scope["branch"]}],
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notes}], "results": results, "properties": {"scope": scope}}])
    raw = raw_runs(gate, commit, spot, about)
    write(f"{gate}.raw", raw)
    n = sum(f["where"] == "now" for f in findings)
    print(f"{title}: {n} in current code, {len(findings) - n} in history only, {len(gaps)} gap(s). Raw: {sum(len(r['results']) for r in raw)} result(s) in {len(raw)} tool run(s)")


def load(path):
    """What the summary page needs from our report."""
    with open(path) as fh:
        run = json.load(fh)["runs"][0]
    findings = []
    for r in run["results"]:
        spot = r["locations"][0]["physicalLocation"]
        findings.append(dict(r["properties"], control=r["ruleId"], link=r["hostedViewerUri"], line=spot.get("region", {}).get("startLine", 0),
                             file=urllib.parse.unquote(spot["artifactLocation"]["uri"], errors="surrogateescape")))
    gaps = [{"controls": n["properties"]["controls"], "text": n["message"]["text"]} for n in run["invocations"][0]["toolExecutionNotifications"]]
    return {"commit": run["versionControlProvenance"][0]["revisionId"], "scope": run["properties"]["scope"], "findings": findings, "gaps": gaps}

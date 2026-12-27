"""Secrets: Gitleaks and TruffleHog."""
import hashlib, json, os, re
from common import E, RAW, REPO, Blobs, git, head_files, run, scope, some, text
from sarif import link, location, save, tool_report

LEAKS = ["aws-access-token", "azure-ad-client-secret", "github-pat", "npm-access-token", "private-key"]   # rules of Gitleaks itself


def scan():
    docker = ["docker", "run", "--rm", "-v", f"{REPO}:/repo:ro", "-v", f"{RAW}:/raw", "-e", "GIT_CONFIG_COUNT=1",
              "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
              "-e", "GITLEAKS_CONFIG_TOML=[extend]\nuseDefault = true"]   # never a config from the scanned repository
    # first-parent: also reads what a merge commit itself adds, which git log leaves out by default
    run(*docker, E("GITLEAKS_IMAGE"), "git", *(f"--enable-rule={r}" for r in LEAKS), "--ignore-gitleaks-allow", "--no-banner", "--exit-code", "183",
        "--log-opts=--all --full-history --diff-merges=first-parent", "--report-format", "json", "--report-path", "/raw/gitleaks.json", "/repo", ok=(0, 183))
    # The online check of a valid private key can hang for good and ignores TruffleHog's own timeout (3.97.9), so keys are found without it
    with open(f"{RAW}/trufflehog.json", "wb") as fh:
        for which in (["--include-detectors=AWS,Azure,Github,NpmToken"], ["--include-detectors=PrivateKey", "--no-verification"]):
            run(*docker, E("TRUFFLEHOG_IMAGE"), "git", "file:///repo", "--bare", *which, "--no-ignore-tag", "--fail", "--fail-on-scan-errors",
                "--no-update", "--json", ok=(0, 183), stdout=fh)
    controls = {"aws": "C-01", "azure": "C-01", "github": "C-02", "npm": "C-02", "private": "C-03"}   # how the rule and detector names of both tools start
    kind = lambda name: next(k for k in controls if name.lower().startswith(k))
    hits = []
    with open(f"{RAW}/gitleaks.json") as fh:
        for r in json.load(fh) or []:
            hits.append(dict(tool="Gitleaks", rule=r["RuleID"], kind=kind(r["RuleID"]), file=r["File"], line=r["StartLine"], end=r["EndLine"], about=r["Description"],
                             commit=r["Commit"], date=r["Date"][:10], live=False, value=r["Secret"]))
    with open(f"{RAW}/trufflehog.json") as fh:
        for r in (json.loads(row) for row in fh if row.startswith("{")):
            if "DetectorName" not in r:
                continue
            g, name = r["SourceMetadata"]["Data"]["Git"], r["DetectorName"]
            hits.append(dict(tool="TruffleHog", rule=name, kind=kind(name), file=g["file"], line=g.get("line", 0), end=0, about=r.get("DetectorDescription") or name,
                             commit=g["commit"], date=g["timestamp"][:10], live=r.get("Verified", False), value=r["Raw"]))
    for tool in ("Gitleaks", "TruffleHog"):   # neither gets its own SARIF: the values must stay out
        tool_report(tool, [{"ruleId": h["rule"], "level": "error", "message": {"text": f"{h['about']} (value left out)"}, "locations": location(h["file"], h["line"], h["end"]),
                            "hostedViewerUri": link(h["commit"], h["file"], h["line"]), "properties": {k: h[k] for k in ("commit", "date", "live")}} for h in hits if h["tool"] == tool])
    # one finding per secret value; the value itself never leaves this function
    def norm(v):
        return re.sub(r"\s|\\[nr]", "", v)
    groups = {}
    for h in hits:
        groups.setdefault(hashlib.sha256(norm(h["value"]).encode()).digest(), []).append(h)
    # One secret can be cut in two ways: by the two tools, or a private key by Gitleaks itself (as written and decoded). Anything else close by is another secret
    only = lambda g, tool: all(h["tool"] == tool for h in g)
    near = lambda a, b: all(a[k] == b[k] for k in ("kind", "commit", "file")) and abs(a["line"] - b["line"]) <= (a["kind"] == "private")
    for k in list(groups):
        g = groups[k]
        twin = next((o for o in groups.values() if o is not g and (g[0]["kind"] == "private" or only(g, "TruffleHog") and only(o, "Gitleaks"))
                     and any(near(a, b) for a in o for b in g)), None)
        if twin:
            twin += groups.pop(k)
    now, blobs = head_files(), Blobs()
    current = {p: norm(blobs.read(b).decode("utf-8", "replace")) for p, b in now.items()} if groups else {}
    findings = []
    for g in groups.values():
        g.sort(key=lambda h: h["date"])
        value = norm(g[0]["value"])
        here = sorted(p for p, body in current.items() if value and value in body)
        if not here:   # decoded values are not in the file as text: is the file version that held it still current?
            here = [h["file"] for h in g if now.get(h["file"]) and
                    text(git("ls-tree", "-z", h["commit"], "--", h["file"])).split("\t")[0].endswith(now[h["file"]])]
        tools = sorted({h["tool"] for h in g})
        files = sorted({h["file"] for h in g} | set(here))
        first = next((h for h in g if h["file"] in here), g[0]) if here else g[0]
        live = any(h["live"] for h in g)
        findings.append({
            "control": controls[g[0]["kind"]], "where": "now" if here else "history", "file": here[0] if here else first["file"], "line": first["line"],
            "commit": first["commit"], "date": first["date"], "rule": ", ".join(sorted({h["rule"] for h in g})), "live": live, "versions": len({h["commit"] for h in g}),
            "detail": ("LIVE: the provider accepted it. " if live else "") + f"Found by {' and '.join(tools)}" + (", not tested online" if g[0]["kind"] == "private" else "")
                      + (f"; also in {some(set(files) - {here[0] if here else first['file']}, 3)}" if len(files) > 1 else "")})
    for name in ("gitleaks.json", "trufflehog.json"):   # these hold secret values
        os.remove(f"{RAW}/{name}")
    save("secrets", findings, [], scope())

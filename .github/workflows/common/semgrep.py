"""Semgrep with public rules, used by the sast and iac gates. No rule of our own."""
import json, os, urllib.request
from common import RAW, TMP, run


def load_rules(names):   # p/<pack> or r/<rule> of the public registry, semgrep.dev
    import yaml
    loader, rules = getattr(yaml, "CSafeLoader", yaml.SafeLoader), {}
    for name in names.split():
        req = urllib.request.Request(f"https://semgrep.dev/c/{name}", headers={"User-Agent": "security-baseline-scan"})
        found = yaml.load(urllib.request.urlopen(req, timeout=120).read(), loader)["rules"]
        if not found:
            raise SystemExit(f"::error::no Semgrep rule at {name}")
        rules.update({r["id"]: r for r in found})
    return rules


def semgrep(rules, *extra):
    with open(f"{RAW}/rules.yaml", "w") as fh:
        json.dump({"rules": list(rules.values())}, fh, default=str)
    with open(f"{TMP}/tree/.semgrepignore", "w") as fh:   # Semgrep skips tests, build and vendor folders without this file
        fh.write("node_modules/\n*.min.js\n")
    run("semgrep", "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--disable-nosem", "--quiet", "--json",
        "--output", f"{RAW}/semgrep.json", f"--sarif-output={RAW}/semgrep.sarif", "--config", f"{RAW}/rules.yaml", *extra, ".", cwd=f"{TMP}/tree")
    with open(f"{RAW}/semgrep.sarif") as fh:
        sarif = fh.read()
    with open(f"{RAW}/semgrep.sarif", "w") as fh:   # Semgrep puts the folder of the rules file in front of each rule name
        fh.write(sarif.replace(RAW.strip("/").replace("/", ".") + ".", ""))
    with open(f"{RAW}/semgrep.json") as fh:
        return json.load(fh)

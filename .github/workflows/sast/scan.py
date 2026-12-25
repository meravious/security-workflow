"""SAST: Semgrep."""
import collections, json, os, re, urllib.request
from common import E, NOW, RAW, TMP, checkout_now, gap, left_out, merge, past_files, past_paths, place, repo_path, run, scope, some
from sarif import save

HERE = os.path.dirname(os.path.abspath(__file__))   # the rules are next to this file
LANG = {"python": "py", "javascript": "js jsx mjs cjs", "typescript": "ts tsx mts cts", "java": "java", "kotlin": "kt kts", "scala": "scala", "csharp": "cs",
        "go": "go", "php": "php", "ruby": "rb", "c": "c h", "cpp": "cc cpp cxx hpp hh hxx", "rust": "rs", "swift": "swift", "apex": "cls",
        "bash": "sh bash", "PowerShell": "ps1 psm1", "Visual Basic": "vb", "Objective-C": "m mm", "Perl": "pl pm", "Lua": "lua", "Dart": "dart",
        "Delphi": "pas dpr", "Groovy": "groovy", "SQL": "sql", "Elixir": "ex exs", "Batch": "bat cmd"}
EXT = {e: lang for lang, exts in LANG.items() for e in exts.split()}
SAME = {"kt": "kotlin", "js": "javascript", "ts": "typescript", "py": "python", "golang": "go", "c#": "csharp", "c++": "cpp", "sh": "bash"}
TEMPLATES = {"html", "htm", "vue", "svelte", "ejs", "erb", "jinja", "j2", "jsp", "cshtml", "razor", "twig", "mustache", "hbs", "tf", "yml", "yaml"}
SHELLS = dict.fromkeys(("sh", "bash", "dash", "ksh", "zsh"), "bash")
PROGRAMS = {**SHELLS, "python": "python", "node": "javascript", "ruby": "ruby", "php": "php", "perl": "Perl", "lua": "Lua"}   # first line of a script without a file extension
CWES = {"78": "C-01", "22": "C-02", "89": "C-03", "79": "C-04"}
LIMIT = 1_000_000   # bytes, Semgrep's own limit


def cwes(meta):
    tags = (meta or {}).get("cwe") or []
    tags = [tags] if isinstance(tags, str) else tags
    return {m.group(1) for t in tags for m in [re.match(r"CWE-(\d+)\b", str(t))] if m} & set(CWES)


def ext(path):
    return path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""


def script(data):   # the language of a file without an extension, from its first line
    m = re.match(rb"#!\s*(?:\S*/)?(?:env\s+(?:-\S+\s+|\w+=\S+\s+)*(?:\S*/)?)?([a-z]+)", data)
    return PROGRAMS.get(m[1].decode()) if m else None


def scan():
    import yaml
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    rules, covered = {}, collections.defaultdict(set)
    with open(f"{HERE}/semgrep-rules.yml", encoding="utf-8") as fh:
        sources = [(p, None) for p in E("SEMGREP_PACKS").split()] + [("local", fh.read())]
    for name, body in sources:
        if body is None:
            req = urllib.request.Request(f"https://semgrep.dev/c/p/{name}", headers={"User-Agent": "security-baseline-scan"})
            body = urllib.request.urlopen(req, timeout=120).read()
        for r in yaml.load(body, loader)["rules"]:
            hit = cwes(r.get("metadata"))
            if hit:   # the gate counts these four CWEs only, so no other rule is loaded: a long history scans in a fraction of the time
                rules[r["id"]] = r
                for lang in r["languages"]:
                    covered[SAME.get(lang.lower(), lang.lower())] |= {CWES[c] for c in hit}
    with open(f"{RAW}/rules.yaml", "w") as fh:
        json.dump({"rules": list(rules.values())}, fh)
    print(f"Semgrep rules for CWE-78, 22, 89 and 79: {len(rules)}")
    want = lambda p: (ext(p) in EXT or ext(p) in TEMPLATES) and not p.startswith(".github/")
    bare = lambda p: "." not in p.rsplit("/", 1)[-1] and not p.startswith(".github/")
    checkout_now()
    big_old = []   # Semgrep does not read files over 1 MB
    info, index, now = past_files(lambda p: want(p) or bare(p), lambda p, data: (want(p) or script(data)) and (len(data) <= LIMIT or big_old.append(p)))
    scripts = {}   # Semgrep reads a file without an extension only if it may be executed and names a program it knows: see to both in the scan copy
    for p in [f"now/{p}" for p in now if bare(p)] + [p for p in past_paths() if bare(repo_path(p))]:
        with open(f"{TMP}/tree/{p}", "rb") as fh:
            data = fh.read()
        if lang := script(data):
            scripts[p] = lang
            program = {"python": "python3", "javascript": "node"}.get(lang, lang.lower())
            with open(f"{TMP}/tree/{p}", "wb") as fh:
                fh.write(f"#!/usr/bin/env {program}\n".encode() + data.partition(b"\n")[2])
            os.chmod(f"{TMP}/tree/{p}", 0o755)
    with open(f"{TMP}/tree/.semgrepignore", "w") as fh:   # Semgrep skips tests, build and vendor folders without this file
        fh.write("node_modules/\n*.min.js\n")
    run("semgrep", "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--disable-nosem", "--quiet", "--json",
        "--output", f"{RAW}/semgrep.json", f"--sarif-output={RAW}/semgrep.sarif", "--config", f"{RAW}/rules.yaml", "--exclude", ".github", ".", cwd=f"{TMP}/tree")
    with open(f"{RAW}/semgrep.sarif") as fh:
        sarif = fh.read()
    with open(f"{RAW}/semgrep.sarif", "w") as fh:   # Semgrep puts the folder of the rules file in front of each rule name
        fh.write(sarif.replace(RAW.strip("/").replace("/", ".") + ".", ""))
    with open(f"{RAW}/semgrep.json") as fh:
        data = json.load(fh)
    found, marked = [], 0
    for r in data["results"]:
        hit, path = cwes(r["extra"].get("metadata")), f"{TMP}/tree/{r['path']}"
        at = place(r["path"], info, index, now)
        if r["extra"].get("is_ignored"):
            marked += at["where"] == "now"
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            code = " ".join(" ".join(fh.read().split("\n")[r["start"]["line"] - 1:r["end"]["line"]]).split())
        for c in hit:
            found.append(dict(at, control=CWES[c], line=r["start"]["line"], rule=r["check_id"].split(".")[-1], detail=f"CWE-{c}", code=code))
    current = merge([f for f in found if f["where"] == "now"], lambda f: (f["control"], f["file"], f["line"]))
    same = collections.defaultdict(list)
    for f in current:
        same[f["control"], f["file"], f["code"]].append(f)
    older = []
    for f in merge([f for f in found if f["where"] == "history"], lambda f: (f["control"], f["file"], f["code"])):
        for hit in same.get((f["control"], f["file"], f["code"]), []):   # still there: only the first commit is news
            if f["date"] and f["date"] <= (hit["date"] or "9"):
                hit["commit"], hit["date"] = f["commit"], f["date"]
            hit["versions"] += f["versions"]
        if (f["control"], f["file"], f["code"]) not in same:
            older.append(f)
    for f in current + older:
        del f["code"]
    gaps, files = [], collections.Counter(EXT[ext(p)] for p in {p for p, _ in index} | set(now) if ext(p) in EXT and not p.startswith(".github/"))
    files.update({repo_path(p): lang for p, lang in scripts.items()}.values())
    for lang, n in files.most_common():
        missing = [c for c in CWES.values() if c not in covered[lang]]
        if missing:
            gaps.append(gap(missing, f"{lang}: {n} file(s), Semgrep has no rule for {', '.join(sorted(missing))}"))
    big = [p for p in now if (want(p) or f"now/{p}" in scripts) and os.path.isfile(f"{NOW}/{p}") and os.path.getsize(f"{NOW}/{p}") > LIMIT]
    if big:
        gaps.append(gap(list(CWES.values()), f"Over 1 MB, not scanned: {some(big)}"))
    if big_old:
        gaps.append(gap(list(CWES.values()), f"{len(big_old)} older file version(s) over 1 MB, not scanned: {some(set(big_old))}"))
    done = {p.removeprefix("./") for p in data["paths"]["scanned"]}
    files_given = [f"now/{p}" for p in now if p not in big] + past_paths()
    language = lambda p: scripts.get(p) or (EXT.get(ext(p)) if want(repo_path(p)) else None)
    gaps += left_out(list(CWES.values()), "Skipped by Semgrep (node_modules, minified or an ignore file)",
                     [p for p in files_given if language(p) and covered[language(p)] and p not in done])
    broken = collections.defaultdict(set)
    for e in data["errors"]:
        kind = e["type"] if isinstance(e["type"], str) else e["type"][0]
        if e.get("path"):
            at = place(e["path"], info, index, now)
            broken[kind, at["where"]].add(at["file"])
    for (kind, where), paths in broken.items():
        gaps.append(gap([], f"Semgrep {kind} in {'older versions of ' if where == 'history' else ''}{len(paths)} file(s): {some(paths)}"))
    if marked:
        gaps.append(gap([], f"{marked} finding(s) in current code carry a nosemgrep mark and are not listed"))
    save("sast", current + older, gaps, dict(scope(), languages=dict(files)), lambda t: place(t, info, index, now))

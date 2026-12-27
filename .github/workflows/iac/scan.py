"""IaC Security: Trivy, and Semgrep for IAM admin policies."""
import glob, os, re, shutil
from common import E, NOW, PAST, TMP, Blobs, checkout_now, gap, git, history, left_out, merge, past_files, past_paths, place, put, repo_path, scope, some, text
from sarif import save
from semgrep import load_rules, semgrep
from trivy import trivy

IDS = {"I-02": ["AWS107", "AWS105"], "I-03": ["KSV17", "KSV103", "KSV9", "KSV10", "KSV8", "KSV23", "KSV22"], "I-04": ["KSV111", "KSV44"]}
CHART = re.compile(r"Chart\.(yaml|lock)|\.helmignore|values[^/]*\.ya?ml|(templates|charts|crds)/.+")   # the parts of a Helm chart
TF = re.compile(r"\.(tf|tf\.json|tfvars)$")

UNREAD = re.compile(r"""aws_iam_policy_document|\binline_policy\b|AWS::IAM::|\bpolicy\s*=\s*(<<|"\s*{|(template)?file\()""")   # IAM policies that the Semgrep rule does not read


def admin_policies():
    """(file, line, resource) of each policy that allows every action on every resource, and the files with a policy that the rule does not read."""
    data = semgrep(load_rules(E("SEMGREP_IAM_RULES")))
    hits, unread = [], [e["path"] for e in data["errors"] if e.get("path")]
    for r in data["results"]:
        with open(f"{TMP}/tree/{r['path']}", encoding="utf-8", errors="replace") as fh:
            above = "".join(fh.readlines()[:r["start"]["line"]])
        owner = re.findall(r'(?m)^\s*(?:resource|data)\s+"?([\w-]+)"?\s+"?([\w-]+)', above)
        hits.append((r["path"], r["start"]["line"], ".".join(owner[-1]) if owner else "", r["check_id"].split(".")[-1]))
    for path in filter(os.path.isfile, glob.glob(f"{TMP}/tree/**/*", recursive=True, include_hidden=True)):
        if re.search(r"\.(tf|tf\.json|ya?ml|json|template)$", path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                if UNREAD.search(fh.read()):
                    unread.append(os.path.relpath(path, f"{TMP}/tree"))
    return hits, unread


def ports(places):   # the ports of an open network rule: SSH and RDP in one group are two problems
    for file, start, end in places:
        if file.startswith(("now/", "past/")):
            with open(f"{TMP}/tree/{file}", encoding="utf-8", errors="replace") as fh:
                block = "".join(fh.readlines()[max(start - 1, 0):end])
            p = {side.lower(): port for side, port in re.findall(r"""(?i)\b(from|to)_?port["']?\s*[=:]\s*["']?([^\s,"'}]+)""", block)}
            if p:
                return ", port " + "-".join(dict.fromkeys(p[s] for s in ("from", "to") if s in p))
    return ""


def scan():
    checkout_now()
    shutil.rmtree(f"{NOW}/.github", ignore_errors=True)
    skip = lambda p: p.startswith(".github/") or "node_modules/" in p
    single = lambda p: not skip(p) and re.search(r"\.(ya?ml|json|template)$", p) and not p.endswith(".tf.json")
    marks = re.compile(rb"apiVersion|AWSTemplateFormatVersion|\"?Resources\"?\s*:")
    info, index, now = past_files(single, lambda p, data: marks.search(data))
    singles = past_paths()
    # Terraform folders and Helm charts only make sense as a whole: rebuild each version of the folder
    index.update(everything := history(lambda p: not skip(p)))
    charts = sorted({p.rpartition("/")[0] for p, _ in everything if p.rsplit("/", 1)[-1] == "Chart.yaml"}, key=len)
    chart_of = lambda p: next((c for c in charts if (not c or p.startswith(c + "/")) and CHART.fullmatch(p[len(c) + 1 if c else 0:])), None)
    tops, blobs, seen = {}, Blobs(), set()
    for (path, _), (commit, date) in everything.items():
        folder, chart = path.rpartition("/")[0], chart_of(path)
        if chart is not None or TF.search(path):
            tops.setdefault((commit, folder if chart is None else chart, chart is not None), date)
    for (commit, folder, chart), date in tops.items():
        rows = git("ls-tree", "-z", *(["-r"] if chart else []), "--full-tree", commit, *(["--", folder + "/"] if folder else [])).split(b"\0")
        files = []
        for row in filter(None, rows):
            meta, path = row.split(b"\t", 1)
            mode, kind, blob = meta.decode().split()
            if kind == "blob" and mode != "120000" and (chart_of(text(path)) == folder if chart else TF.search(text(path))):
                files.append((text(path), blob))
        if not files or all(now.get(p) == b for p, b in files) or (version := (folder, tuple(files))) in seen:
            continue
        seen.add(version)
        n = str(len(info) + 1)
        info[n] = {"commit": commit, "date": date}
        for path, blob in files:
            put(f"{PAST}/{n}", path, blobs.read(blob))
    print(f"Older Terraform folder and Helm chart versions: {len(seen)}")
    admins, unread = admin_policies()
    found, other = [dict(place(path, info, index, now), control="I-01", rule=rule, line=line, detail=f"IAM policy allows every action on every resource ({owner})")
                    for path, line, owner, rule in admins], 0
    report = trivy("config", ".", "trivy", "--misconfig-scanners", "terraform,cloudformation,kubernetes,helm")
    for r in report.get("Results") or []:
        for m in r.get("Misconfigurations") or []:
            name = re.sub(r"^AVD-|-", "", m["ID"])
            name = re.sub(r"(?<=[A-Z])0+(?=\d)", "", name)
            control = next((c for c, ids in IDS.items() if name in ids), None)
            if m["Status"] != "FAIL" or not control:
                other += m["Status"] == "FAIL" and not r["Target"].startswith("past/")
                continue
            cause = m.get("CauseMetadata") or {}
            spots = [(r["Target"], cause.get("StartLine", 0), cause.get("EndLine", 0))]
            spots += [(o["Filename"], o["Location"]["StartLine"], o["Location"]["EndLine"]) for o in cause.get("Occurrences") or []]
            target, line, _ = next((s for s in spots if s[0].startswith(("now/", "past/"))), spots[0])   # a downloaded module: the file that uses it
            about = cause.get("Resource", "") + (ports(spots) if control == "I-02" else "")
            found.append(dict(place(target, info, index, now), control=control, rule=m["ID"], line=line,
                              detail=m["Message"] + (f" ({about.removeprefix(', ')})" if about else "")))
    findings = merge(found, lambda f: (f["control"], f["file"], f["rule"], f["detail"]))
    broken = list(report["broken"])
    for p in [f"now/{p}" for p in now if single(p)] + singles:   # a whole Kubernetes or CloudFormation file that Trivy did not list
        with open(f"{TMP}/tree/{p}", "rb") as fh:
            body = fh.read()
        whole = b"AWSTemplateFormatVersion" in body or all(k in body for k in (b"apiVersion", b"kind", b"metadata"))
        if whole and p not in report["read"] and chart_of(repo_path(p)) is None:
            broken.append(p)
    gaps = left_out(list(IDS), "Trivy could not read the file or a module it uses", broken)
    gaps += left_out(list(IDS), "A trivy:ignore comment hides findings", report["ignored"])
    gaps += left_out(["I-01"], "IAM policies in a form that no public rule reads (policy document, inline_policy, text, CloudFormation)", unread)
    gaps += left_out(list(IDS), "Trivy does not read nested blocks in Terraform JSON", glob.glob("**/*.tf.json", root_dir=f"{TMP}/tree", recursive=True, include_hidden=True))
    bicep = {p for p, _ in everything if p.endswith(".bicep")}
    if bicep:
        gaps.append(gap(list(IDS), f"Bicep is not scanned: {some(bicep)}"))
    save("iac", findings, gaps, dict(scope(), other_trivy_findings=other), lambda t: place(t, info, index, now))

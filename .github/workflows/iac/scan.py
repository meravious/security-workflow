"""IaC Security: Trivy."""
import os, re, shutil
from common import NOW, PAST, RAW, TMP, Blobs, checkout_now, gap, git, history, left_out, merge, past_files, past_paths, place, put, repo_path, scope, some, text
from sarif import save
from trivy import trivy

HERE = os.path.dirname(os.path.abspath(__file__))   # the rules are next to this file
IDS = {"I-01": ["GATE1"], "I-02": ["AWS107", "AWS105"], "I-03": ["KSV17", "KSV103", "KSV9", "KSV10", "KSV8", "KSV23", "KSV22"], "I-04": ["KSV111", "KSV44"]}
CHART = re.compile(r"Chart\.(yaml|lock)|\.helmignore|values[^/]*\.ya?ml|(templates|charts|crds)/.+")   # the parts of a Helm chart
TF = re.compile(r"\.(tf|tf\.json|tfvars)$")


def scan():
    checkout_now()
    os.makedirs(f"{RAW}/checks", exist_ok=True)
    shutil.copy(f"{HERE}/gate_iam_admin.rego", f"{RAW}/checks")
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
    found, other = [], 0
    report = trivy("config", ".", "trivy", "--misconfig-scanners", "terraform,cloudformation,kubernetes,helm", "--config-check", f"{RAW}/checks",
                   "--check-namespaces", "user")
    for r in report.get("Results") or []:
        for m in r.get("Misconfigurations") or []:
            name = re.sub(r"^AVD-|-", "", m["ID"])
            name = re.sub(r"(?<=[A-Z])0+(?=\d)", "", name)
            control = next((c for c, ids in IDS.items() if name in ids), None)
            if m["Status"] != "FAIL" or not control:
                other += m["Status"] == "FAIL" and not r["Target"].startswith("past/")
                continue
            cause = m.get("CauseMetadata") or {}
            spots = [(r["Target"], cause.get("StartLine", 0))] + [(o["Filename"], o["Location"]["StartLine"]) for o in cause.get("Occurrences") or []]
            target, line = next((s for s in spots if s[0].startswith(("now/", "past/"))), spots[0])   # a downloaded module: the file that uses it
            found.append(dict(place(target, info, index, now), control=control, rule=m["ID"], line=line,
                              detail=m["Message"] + (f" ({cause['Resource']})" if cause.get("Resource") else "")))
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
    bicep = {p for p, _ in everything if p.endswith(".bicep")}
    if bicep:
        gaps.append(gap(list(IDS), f"Bicep is not scanned: {some(bicep)}"))
    save("iac", findings, gaps, dict(scope(), other_trivy_findings=other), lambda t: place(t, info, index, now))

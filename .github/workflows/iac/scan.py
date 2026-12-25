"""IaC Security: Trivy."""
import os, re, shutil
from common import NOW, PAST, RAW, Blobs, checkout_now, gap, git, history, merge, past_files, place, put, save, scope, some, text
from trivy import trivy

HERE = os.path.dirname(os.path.abspath(__file__))   # the rules are next to this file
IDS = {"I-01": ["GATE1"], "I-02": ["AWS107", "AWS105"], "I-03": ["KSV17", "KSV103", "KSV9", "KSV10", "KSV8", "KSV23", "KSV22"], "I-04": ["KSV111", "KSV44"]}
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
    # Terraform folders and Helm charts only make sense as a whole: rebuild each version of the folder
    index.update(everything := history(lambda p: not skip(p)))
    charts = {p.rpartition("/")[0] for p, _ in everything if p.rsplit("/", 1)[-1] == "Chart.yaml"}
    tops, blobs, seen = {}, Blobs(), set()
    for (path, _), (commit, date) in everything.items():
        folder = path.rpartition("/")[0]
        chart = next((c for c in sorted(charts, key=len) if folder == c or folder.startswith(c + "/") or c == ""), None)
        if chart is not None or TF.search(path):
            tops.setdefault((commit, folder if chart is None else chart, chart is not None), date)
    for (commit, folder, chart), date in tops.items():
        rows = git("ls-tree", "-z", *(["-r"] if chart else []), "--full-tree", commit, *(["--", folder + "/"] if folder else [])).split(b"\0")
        files = []
        for row in filter(None, rows):
            meta, path = row.split(b"\t", 1)
            mode, kind, blob = meta.decode().split()
            if kind == "blob" and mode != "120000" and (chart or TF.search(text(path))):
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
    reports = [trivy("config", d, f"trivy-{d}", "--misconfig-scanners", "terraform,cloudformation,kubernetes,helm", "--config-check", f"{RAW}/checks",
                     "--check-namespaces", "user") for d in (["now", "past"] if info else ["now"])]
    for prefix, report in zip(("now", "past"), reports):
        for r in report.get("Results") or []:
            for m in r.get("Misconfigurations") or []:
                name = re.sub(r"^AVD-|-", "", m["ID"])
                name = re.sub(r"(?<=[A-Z])0+(?=\d)", "", name)
                control = next((c for c, ids in IDS.items() if name in ids), None)
                if m["Status"] != "FAIL" or not control:
                    other += m["Status"] == "FAIL" and prefix == "now"
                    continue
                cause = m.get("CauseMetadata") or {}
                found.append(dict(place(f"{prefix}/{r['Target']}", info, index, now), control=control, rule=m["ID"], line=cause.get("StartLine", 0),
                                  detail=m["Message"] + (f" ({cause['Resource']})" if cause.get("Resource") else "")))
    findings = merge(found, lambda f: (f["control"], f["file"], f["rule"], f["detail"]))
    gaps = []
    bicep = [p for p in now if p.endswith(".bicep")]
    if bicep:
        gaps.append(gap(list(IDS), f"Bicep is not scanned: {some(bicep)}"))
    save("iac", findings, gaps, dict(scope(), other_trivy_findings=other))

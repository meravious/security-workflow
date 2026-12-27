"""IaC Security: Trivy, and Checkov for IAM admin policies."""
import glob, json, os, re, shutil, subprocess
from common import E, NOW, PAST, RAW, TMP, Blobs, checkout_now, gap, git, history, left_out, merge, past_files, past_paths, place, put, repo_path, run, scope, some, text
from sarif import save
from trivy import trivy

IDS = {"I-02": ["AWS107", "AWS105"], "I-03": ["KSV17", "KSV103", "KSV9", "KSV10", "KSV8", "KSV23", "KSV22"], "I-04": ["KSV111", "KSV44"]}
CHART = re.compile(r"Chart\.(yaml|lock)|\.helmignore|values[^/]*\.ya?ml|(templates|charts|crds)/.+")   # the parts of a Helm chart
TF = re.compile(r"\.(tf|tf\.json|tfvars)$")
ADMIN = ["CKV_AWS_1", "CKV_AWS_62"]   # Checkov: IAM policies that allow full "*-*" administrative privileges
UNREAD = re.compile(r"""\binline_policy\b|AWS::IAM::ManagedPolicy|\bpolicy\s*=\s*(template)?file\(""")   # where Checkov does not see such a policy


def iac_files():
    for path in filter(os.path.isfile, glob.glob(f"{TMP}/tree/**/*", recursive=True, include_hidden=True)):
        if re.search(r"\.(tf|ya?ml|json|template)$", path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                yield os.path.relpath(path, f"{TMP}/tree"), fh.read()


def admin_policies():
    """Trivy has no public rule for admin policies, Checkov does. Returns its results, and the gaps."""
    run("docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", "-e", "CKV_IGNORE_HIDDEN_DIRECTORIES=False",
        "-v", f"{TMP}:{TMP}", "-w", f"{TMP}/tree", E("CHECKOV_IMAGE"), "--directory", ".", "--framework", "terraform", "cloudformation", "--check", ",".join(ADMIN),
        "--skip-download", "--soft-fail", "--quiet", "--compact", "--output", "json", "--output", "sarif", "--output-file-path", f"{RAW}/checkov", stdout=subprocess.DEVNULL)
    shutil.copy(f"{RAW}/checkov/results_sarif.sarif", f"{RAW}/checkov.sarif")
    with open(f"{RAW}/checkov/results_json.json") as fh:
        reports = json.load(fh)
    results = [r["results"] for r in (reports if isinstance(reports, list) else [reports]) if "results" in r]   # one per language, none without IaC
    gaps = left_out(["I-01"], "A checkov:skip comment hides findings", {c["file_path"].strip("/") for r in results for c in r.get("skipped_checks", [])})
    gaps += left_out(["I-01"], "IAM policies in a form that no public rule reads (inline_policy, a policy in another file, CloudFormation managed policy)",
                     [path for path, body in iac_files() if UNREAD.search(body)])
    return [c for r in results for c in r.get("failed_checks", [])], gaps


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
    admins, policy_gaps = admin_policies()
    found, other = [dict(place(c["file_path"].strip("/"), info, index, now), control="I-01", rule=c["check_id"], line=c["file_line_range"][0],
                         detail=f"IAM policy allows every action on every resource ({c['resource']})") for c in admins], 0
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
    gaps += policy_gaps
    gaps += left_out(list(IDS), "Trivy does not read nested blocks in Terraform JSON", glob.glob("**/*.tf.json", root_dir=f"{TMP}/tree", recursive=True, include_hidden=True))
    bicep = {p for p, _ in everything if p.endswith(".bicep")}
    if bicep:
        gaps.append(gap(list(IDS), f"Bicep is not scanned: {some(bicep)}"))
    save("iac", findings, gaps, dict(scope(), other_trivy_findings=other), lambda t: place(t, info, index, now))

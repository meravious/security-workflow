"""Shared by all parts: paths, the gate list, git reading, placing and saving findings."""
import glob, json, os, re, shutil, subprocess, urllib.parse

E = os.environ.get
TMP = E("RUNNER_TEMP", "/tmp") + "/baseline"
REPO, NOW, PAST, RAW, OUT = f"{TMP}/repo.git", f"{TMP}/tree/now", f"{TMP}/tree/past", f"{TMP}/raw", f"{TMP}/out"
GATES = {
    "secrets": ("Secrets", {"C-01": "Cloud credential (AWS, Azure)", "C-02": "GitHub PAT or npm token", "C-03": "Private key"}),
    "sast": ("SAST", {"C-01": "OS command injection (CWE-78)", "C-02": "Path traversal (CWE-22)",
                      "C-03": "SQL injection (CWE-89)", "C-04": "Cross-site scripting (CWE-79)"}),
    "sca": ("SCA", {"C-01": "Dependency has a CVE in CISA KEV", "C-02": "Restrictive license", "C-03": "SBOM"}),
    "container": ("Container Scanning", {"C-01": "Image has a CVE in CISA KEV", "C-02": "Image runs as root"}),
    "iac": ("IaC Security", {"I-01": 'IAM policy grants "*" on "*"', "I-02": "SSH or RDP open to the internet",
                             "I-03": "Pod breaks Pod Security Standards Baseline", "I-04": "cluster-admin binding or wildcard RBAC"}),
}


def run(*cmd, ok=(0,), **kw):
    p = subprocess.run([str(c) for c in cmd], **kw)
    if p.returncode not in ok:
        raise SystemExit(f"::error::{cmd[0]} {cmd[1] if len(cmd) > 1 else ''} stopped with exit code {p.returncode}")
    return p


def git(*args):
    return run("git", "-C", REPO, *args, stdout=subprocess.PIPE).stdout


def text(b):
    return b.decode("utf-8", "surrogateescape")


def clean(s):   # file names and scanner messages come from the repo: keep them out of Markdown and workflow commands
    return re.sub(r"[\x00-\x1f\x7f`|<>\[\]]", " ", str(s).encode("utf-8", "replace").decode())[:300]


def output(name, value):
    with open(E("GITHUB_OUTPUT", os.devnull), "a") as fh:
        fh.write(f"{name}={value}\n")


def tokens(args):   # NUL separated git output, read as a stream: a large repo prints gigabytes here
    p = subprocess.Popen(["git", "-C", REPO, *args], stdout=subprocess.PIPE)
    rest = b""
    while chunk := p.stdout.read(1 << 20):
        *parts, rest = (rest + chunk).split(b"\0")
        yield from parts
    if rest:
        yield rest
    if p.wait():
        raise SystemExit("::error::git log failed")


class Blobs:   # one git process for all file reads
    def __init__(self):
        self.p = subprocess.Popen(["git", "-C", REPO, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def read(self, blob):
        self.p.stdin.write(blob.encode() + b"\n")
        self.p.stdin.flush()
        head = self.p.stdout.readline().split()
        if head[-1] == b"missing":
            return b""
        data = self.p.stdout.read(int(head[2]))
        self.p.stdout.read(1)
        return data


def head_files():   # {path: blob} of the commit the run was started on
    files = {}
    for row in git("ls-tree", "-r", "-z", "--full-tree", "refs/baseline/head").split(b"\0"):
        if row:
            meta, path = row.split(b"\t", 1)
            mode, kind, blob = meta.decode().split()
            if kind == "blob" and mode != "120000":
                files[text(path)] = blob
    return files


def history(want):   # {(path, blob): (commit, date)}, oldest first: every version of every wanted file (only the main branch was fetched)
    seen, commit, meta = {}, None, None
    for tok in tokens(["log", "--all", "--reverse", "-m", "--raw", "-z", "--no-abbrev", "--no-renames", "--format=%x01%H %cs"]):
        tok = tok.lstrip(b"\n")
        if tok.startswith(b"\x01"):
            commit, meta = tuple(tok[1:].decode().split()[:2]), None
        elif meta is None and tok.startswith(b":"):
            meta = tok.decode().split()
        elif meta:
            path = text(tok)
            if meta[1].startswith("100") and want(path):
                seen.setdefault((path, meta[3]), commit)
            meta = None
    return seen


def put(root, path, data):
    parts = path.split("/")
    if path.startswith("/") or any(p in ("", ".", "..", ".git") for p in parts):
        return
    os.makedirs(os.path.join(root, *parts[:-1]), exist_ok=True)
    with open(os.path.join(root, path), "wb") as fh:
        fh.write(data)


def checkout_now():
    shutil.rmtree(f"{TMP}/tree", ignore_errors=True)
    git("worktree", "prune")
    git("worktree", "add", "--quiet", "--detach", NOW, "refs/baseline/head")
    os.remove(f"{NOW}/.git")
    os.makedirs(PAST, exist_ok=True)


def past_files(want, keep=lambda path, data: True):
    """Write each file version that is not in the current code to PAST/<n>/<path>. Returns {n: info} and the index.
    No size limit here: a gate that leaves a version out says so in its gaps."""
    index, now, blobs, info = history(want), head_files(), Blobs(), {}
    for (path, blob), (commit, date) in index.items():
        if now.get(path) == blob:
            continue
        data = blobs.read(blob)
        if keep(path, data):
            n = str(len(info) + 1)
            put(f"{PAST}/{n}", path, data)
            info[n] = {"commit": commit, "date": date}
    print(f"Current code: {len([p for p in now if want(p)])} files. History only: {len(info)} older file versions.")
    return info, index, now


def past_paths():   # the older versions written for the scanner, as "past/<n>/<path>"
    return [os.path.relpath(p, f"{TMP}/tree") for p in glob.glob(f"{PAST}/**", recursive=True, include_hidden=True) if os.path.isfile(p)]


def repo_path(p):   # "now/<path>" or "past/<n>/<path>" -> path, empty for the top folder
    return "/".join(p.split("/")[1 if p.startswith("now") else 2:])


def left_out(controls, why, paths):   # a gap for "now/<path>" and "past/<n>/<path>" files, or none
    names = {(repo_path(p) or "chart at the repository root") + (" (older version)" if p.startswith("past/") else "") for p in paths}
    return [gap(controls, f"{why}, {len(names)} file(s): {some(names)}")] if names else []


def place(target, info, index, now):   # scanner path -> where, repo path, first commit, date
    target = target.removeprefix(f"{TMP}/tree/").removeprefix("./")
    if target.startswith("past/"):
        _, n, path = target.split("/", 2)
        return dict(where="history", file=path, **info[n])
    path = target.removeprefix("now/")
    commit, date = index.get((path, now.get(path)), ("", ""))
    return {"where": "now", "file": path, "commit": commit, "date": date}


def merge(findings, key):   # one entry per problem: current code wins, the oldest commit and the number of versions stay
    out = {}
    for f in findings:
        k = key(f)
        old = out.get(k)
        if not old:
            out[k] = dict(f, versions=1)
            continue
        first = min((x for x in (old, f) if x["date"]), key=lambda x: x["date"], default=old)
        keep = f if (f["where"] == "now" and old["where"] != "now") else old
        rules = sorted(set(old["rule"].split(", ")) | set(f["rule"].split(", ")))
        out[k] = dict(keep, commit=first["commit"], date=first["date"], versions=old["versions"] + 1, rule=", ".join(rules))
    return list(out.values())


def link(gate, f, commit):
    sha, line = commit if f["where"] == "now" else f["commit"], f.get("line")
    path = urllib.parse.quote(f["file"].encode("utf-8", "surrogateescape"))
    return f"{E('GITHUB_SERVER_URL')}/{E('GITHUB_REPOSITORY')}/blob/{sha}/{path}" + (f"#L{line}" if line and gate != "secrets" else "")


def save(gate, findings, gaps, scope):
    os.makedirs(OUT, exist_ok=True)
    findings.sort(key=lambda f: (f["where"] != "now", f["control"], not f.get("live"), f["file"], f.get("line", 0)))
    title, names = GATES[gate]
    commit = scope.pop("commit")
    if not_fetched := scope.pop("not_fetched"):
        gaps = gaps + [gap(list(names), f"Not fetched, so not scanned: {not_fetched}")]
    for f in findings:
        f.update(control_name=names[f["control"]], link=link(gate, f, commit))
    count = lambda c, now: sum(f["control"] == c and (f["where"] == "now") == now for f in findings)
    controls = [{"id": c, "name": name, "in_code_now": count(c, True), "history_only": count(c, False)} for c, name in names.items()]
    with open(f"{OUT}/{gate}.json", "w") as fh:   # the report of this gate
        json.dump({"gate": gate, "title": title, "repository": E("GITHUB_REPOSITORY"), "commit": commit, "scope": scope,
                   "controls": controls, "gaps": gaps, "findings": findings}, fh, indent=1)
    n = sum(f["where"] == "now" for f in findings)
    print(f"{title}: {n} in current code, {len(findings) - n} in history only, {len(gaps)} gap(s)")


def gap(controls, message):
    return {"controls": controls, "text": clean(message)}


def some(items, n=5):
    items = sorted(items)
    return ", ".join(items[:n]) + (f" and {len(items) - n} more" if len(items) > n else "")


def scope():
    with open(f"{TMP}/scope.json") as fh:
        return json.load(fh)

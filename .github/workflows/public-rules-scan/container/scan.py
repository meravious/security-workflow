"""Container Scanning: Trivy."""
import collections, os, re, shutil, subprocess, time
from common import E, NOW, TMP, checkout, checkout_now, clean, gap, left_out, merge, past_files, past_paths, place, scope, some
from sarif import save
from trivy import kev_hits, load_kev, trivy

DOCKERFILE = re.compile(r"(^|/)(Dockerfile[^/]*|[^/]+\.dockerfile|Containerfile)(?<!\.dockerignore)$", re.I)


def base_images(body):
    args, stages, images = {}, set(), set()
    for row in re.sub(r"\\\r?\n", " ", body).splitlines():
        if m := re.match(r"\s*ARG\s+(\w+)=(\S+)", row, re.I):
            args.setdefault(m[1], m[2].strip("\"'"))
        elif m := re.match(r"\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", row, re.I):
            image = re.sub(r"\$\{?(\w+)(?::?-([^}]*))?\}?", lambda v: args.get(v[1]) or v[2] or "$", m[1])
            image = m[1] if "$" in image else image   # a build argument without a default: name it as written
            if image.lower() not in stages and image != "scratch":
                images.add(image)
            if m[2]:
                stages.add(m[2].lower())
    return images


def build(root, path, tag, seconds):
    """With the whole repository as build context, else the folder of the Dockerfile."""
    end = time.monotonic() + seconds
    for context in dict.fromkeys([root, os.path.dirname(f"{root}/{path}")]):
        try:   # no output: it repeats the build steps, and an old one can hold a secret value
            if subprocess.run(["docker", "build", "-t", tag, "-f", f"{root}/{path}", context], timeout=max(1, end - time.monotonic()),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                return True
        except subprocess.TimeoutExpired:
            pass
    return False


def scan():
    checkout_now()
    info, index, now = past_files(DOCKERFILE.search)
    kev, found, gaps, users, built, old_built, about = load_kev(), [], [], collections.defaultdict(list), 0, 0, {}
    config = trivy("config", ".", "trivy-config", "--misconfig-scanners", "dockerfile")
    for r in config.get("Results") or []:
        for m in r.get("Misconfigurations") or []:
            if m["Status"] == "FAIL" and re.search(r"DS-?0*2$", m["ID"]):
                line = (m.get("CauseMetadata") or {}).get("StartLine") or 1
                found.append(dict(place(r["Target"], info, index, now), control="C-02", rule=m["ID"], line=line, detail=m["Message"], key="root"))

    given = [f"now/{p}" for p in now if DOCKERFILE.search(p)] + past_paths()
    gaps += left_out(["C-02"], "Trivy could not read the Dockerfile", [p for p in given if p not in config["read"]])

    def scan_image(image, at, name, *extra):
        about[name] = f"{at['file']} ({'built image' if name.startswith('built') else image})"
        report = trivy("image", image, name, "--scanners", "vuln", *extra)
        for _, v, cve, f in kev_hits(report, kev):
            where = v.get("PkgPath") or ""
            found.append(dict(f, **at, key=(cve, v["PkgName"], v.get("InstalledVersion"), where),
                              detail=f"{f['detail']}{', ' + where if where else ''} ({'built image' if name.startswith('built') else image})"))

    def build_and_scan(root, path, at, name, seconds=3600):
        """True if it built. Then its base images are scanned as part of it, else on their own."""
        tag = f"baseline-scan:{E('GITHUB_RUN_ID', '')}-{scope()['commit'][:12]}-{name}"
        ok = build(root, path, tag, seconds)
        print(f"{clean(path)} ({at['where']}, {at['commit'][:7]}): {'built' if ok else 'did not build'}", flush=True)
        if ok:
            scan_image(tag, at, name)
            subprocess.run(["docker", "image", "rm", "-f", tag], stdout=subprocess.DEVNULL)
        return ok

    def add_bases(path, at, ok):
        with open(f"{TMP}/tree/{path}", errors="replace") as fh:
            for image in base_images(fh.read()):
                if ok:
                    users.setdefault(image, [])
                elif image not in users or users[image]:
                    users[image].append(at)

    no_build, no_time, vendored = [], [], []
    for i, path in enumerate(sorted(p for p in now if DOCKERFILE.search(p))):
        if "node_modules/" in path:
            vendored.append(f"now/{path}")
            continue
        at = place(f"now/{path}", info, index, now)
        ok = build_and_scan(NOW, path, at, f"built-{i}")
        built += ok
        no_build += [] if ok else [f"now/{path}"]
        add_bases(f"now/{path}", at, ok)
    old, end = f"{TMP}/old", time.monotonic() + 60 * float(E("OLD_BUILD_MINUTES"))
    for p in sorted(past_paths(), key=lambda p: int(p.split("/")[1]), reverse=True):   # newest first
        at, left, ok = place(p, info, index, now), end - time.monotonic(), False
        if "node_modules/" in p:
            vendored.append(p)
        elif left <= 0:
            no_time.append(p)
        else:
            checkout(old, at["commit"])   # the files of the commit that brought this version
            ok = build_and_scan(old, at["file"], at, f"built-old-{p.split('/')[1]}", min(3600, left))
            old_built += ok
            no_build += [] if ok else [p]
        add_bases(p, at, ok)
    shutil.rmtree(old, ignore_errors=True)
    for why, paths in (("Dockerfile did not build, so only its base image is scanned", no_build), ("Dockerfile in node_modules, not built", vendored),
                       (f"No time left to build older Dockerfiles ({E('OLD_BUILD_MINUTES')} minutes), so only the base image is scanned", no_time)):
        gaps += left_out(["C-01"], why, paths)
    pulled, failed = 0, []
    for i, (image, places) in enumerate(users.items()):
        if not places:
            continue
        try:
            if "$" in image or image.startswith("-"):
                raise SystemExit
            scan_image(image, min(places, key=lambda a: a["where"] != "now"), f"base-{i}", "--image-src", "remote")
            pulled += 1
        except SystemExit:
            failed.append(image)
    if failed:
        gaps.append(gap(["C-01"], f"Base image(s) not scanned (private, deleted, Windows or set by a build argument): {some(failed)}"))
    findings = merge(found, lambda f: (f["control"], f["file"], f["key"]))
    for f in findings:
        del f["key"]
    save("container", findings, gaps, dict(scope(), images_built=built, old_images_built=old_built, base_images=pulled), lambda t: place(t, info, index, now), about)

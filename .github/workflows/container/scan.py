"""Container Scanning: Trivy."""
import collections, os, re, subprocess
from common import NOW, TMP, checkout_now, clean, gap, left_out, merge, past_files, past_paths, place, scope, some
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


def scan():
    checkout_now()
    info, index, now = past_files(DOCKERFILE.search)
    kev, found, gaps, users, built, about = load_kev(), [], [], collections.defaultdict(list), 0, {}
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

    for i, path in enumerate(sorted(p for p in now if DOCKERFILE.search(p) and "node_modules/" not in p)):
        at, tag = place(f"now/{path}", info, index, now), f"baseline-scan:{scope()['commit'][:12]}-{i}"
        with open(f"{NOW}/{path}", errors="replace") as fh:
            bases = base_images(fh.read())
        ok = False
        for context in dict.fromkeys([NOW, os.path.dirname(f"{NOW}/{path}")]):
            print(f"::group::docker build {clean(path)}", flush=True)
            try:
                ok = subprocess.run(["docker", "build", "-t", tag, "-f", f"{NOW}/{path}", context], timeout=3600).returncode == 0
            except subprocess.TimeoutExpired:
                pass
            print("::endgroup::", flush=True)
            if ok:
                break
        if ok:
            scan_image(tag, at, f"built-{i}")
            subprocess.run(["docker", "image", "rm", "-f", tag], stdout=subprocess.DEVNULL)
            built += 1
        else:
            gaps.append(gap(["C-01"], f"{path} did not build, so only its base image is scanned"))
            for image in bases:
                users[image].append(at)
        for image in bases if ok else ():
            users.setdefault(image, [])   # already scanned as part of the built image
    for p in past_paths():
        with open(f"{TMP}/tree/{p}", errors="replace") as fh:
            at = place(p, info, index, now)
            for image in base_images(fh.read()):
                if image not in users or users[image]:
                    users[image].append(at)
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
    if info:
        gaps.append(gap(["C-01"], f"{len(info)} older Dockerfile version(s) are not built: only their base images are scanned"))
    findings = merge(found, lambda f: (f["control"], f["file"], f["key"]))
    for f in findings:
        del f["key"]
    save("container", findings, gaps, dict(scope(), images_built=built, base_images=pulled), lambda t: place(t, info, index, now), about)

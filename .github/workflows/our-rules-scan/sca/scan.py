"""SCA: Trivy."""
import http.client, json, os, re, time, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from common import OUT, TMP, Blobs, checkout_now, gap, history, left_out, merge, past_files, past_paths, place, scope, some
from sarif import save
from trivy import kev_hits, load_kev, trivy, trivy_run

LOCK = re.compile(r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|requirements[^/]*\.txt|requirements/[^/]+\.txt|Pipfile\.lock|poetry\.lock|uv\.lock|Gemfile\.lock|composer\.lock|"
                  r"Cargo\.lock|go\.mod|pom\.xml|[^/]*gradle\.lockfile|build\.sbt\.lock|packages\.lock\.json|packages\.config|[^/]+\.deps\.json|[^/]*Packages\.props|"
                  r"conan\.lock|mix\.lock|pubspec\.lock|Podfile\.lock|Package\.resolved|environment\.ya?ml)$")
NEEDS = [(r"package\.json", ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"), rb'"(dev|peer|optional)?[dD]ependencies"\s*:\s*\{\s*"'),
         (r"[^/]+\.(cs|vb|fs)proj", ("packages.lock.json", "packages.config", "Directory.Packages.props"), rb"<PackageReference"),
         (r"build\.gradle(\.kts)?", ("gradle.lockfile",), rb"\bdependencies\b"),
         (r"pyproject\.toml", ("poetry.lock", "uv.lock", "requirements.txt"), rb"dependencies"),
         (r"setup\.py", ("poetry.lock", "uv.lock", "requirements.txt"), rb"install_requires"), (r"build\.sbt", ("build.sbt.lock",), rb"libraryDependencies"),
         (r"Pipfile", ("Pipfile.lock",), b""), (r"Gemfile", ("Gemfile.lock",), b""), (r"composer\.json", ("composer.lock",), rb'"require'),
         (r"Cargo\.toml", ("Cargo.lock",), rb"dependencies\]"), (r"conanfile\.(txt|py)", ("conan.lock",), b""), (r"vcpkg\.json", (), rb'"dependencies"'),
         (r"Package\.swift", ("Package.resolved",), rb"\.package\("), (r"Podfile", ("Podfile.lock",), b""), (r"pubspec\.yaml", ("pubspec.lock",), b"")]
MANIFEST = re.compile("(^|/)(" + "|".join(pattern for pattern, _, _ in NEEDS) + ")$")
# Where to look up a licence that the lockfile does not hold: Trivy's name of the lockfile type -> system
SYSTEMS = {**dict.fromkeys(("pip", "pipenv", "poetry", "uv"), "pypi"), **dict.fromkeys(("npm", "yarn", "pnpm", "bun"), "npm"), **dict.fromkeys(("pom", "gradle", "sbt"), "maven"),
           **dict.fromkeys(("nuget", "dotnet-core", "packages-props"), "nuget"), "gomod": "go", "cargo": "cargo", "bundler": "rubygems"}
RESTRICTIVE = re.compile(r"\b[AL]?GPL(?![ -]compatible)|General Public License|Affero|\bCC[ -]BY[ -](NC|ND|SA)|\bSSPL|\bOSL|\bWTFPL|Commons Clause", re.I)
BINARY = re.compile(r"\.(jar|war|dll|so|a|lib|dylib|whl|nupkg)$")


def lockfile(path, data):   # environment.yml is also a common name for other settings
    return not re.search(r"environment\.ya?ml$", path) or b"dependencies:" in data


def fetch(url, down):   # nothing when there is no such page. After 20 failures the service counts as down, so a scan does not wait for it for hours
    for _ in range(3):
        if len(down) > 20:
            break
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "security-baseline-scan"}), timeout=20).read()
        except urllib.error.HTTPError as error:
            if error.code < 500 and error.code not in (408, 429):
                return b""
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(1)
    down.append(url)
    return b""


def removed(name, down):   # npm took the package down as malware and left an empty one: nobody can install it, and malware is not a control of this gate
    try:
        page = json.loads(fetch(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='')}", down) or b"{}")
    except ValueError:
        return False
    return page.get("description") == "security holding package"


def licence(package, down):
    try:
        return public_licence(*package, down)
    except ValueError:   # an answer that is not JSON, for example from a proxy
        down.append(package)
        return "", ""


def public_licence(system, name, version, down):   # (licence, where it is from), or nothing
    quote = lambda x: urllib.parse.quote(x, safe="")
    if system == "pypi":   # deps.dev does not read the classifiers
        info = json.loads(fetch(f"https://pypi.org/pypi/{quote(name)}/{quote(version)}/json", down) or b'{"info": {}}')["info"]
        tags = [c.split(" :: ")[-1] for c in info.get("classifiers") or [] if c.startswith("License :: ") and not c.endswith("OSI Approved")]
        lines = (info.get("license") or "").strip().splitlines()
        return info.get("license_expression") or ", ".join(tags) or (lines[0][:80] if lines and lines[0].upper() != "UNKNOWN" else ""), "PyPI"
    names = json.loads(fetch(f"https://api.deps.dev/v3/systems/{system}/packages/{quote(name)}/versions/{quote(version)}", down) or b"{}").get("licenses") or []
    if system == "maven" and "non-standard" in names:
        group, _, artifact = name.partition(":")
        pom = fetch(f"https://repo1.maven.org/maven2/{quote(group).replace('.', '/')}/{quote(artifact)}/{quote(version)}/{quote(artifact)}-{quote(version)}.pom", down)
        return " OR ".join(re.findall(r"<license>\s*<name>\s*([^<]+?)\s*</name>", pom.decode("utf-8", "replace"))), "Maven Central"
    return "" if "non-standard" in names else (" OR " if system == "maven" else ", ").join(names), "deps.dev"   # Maven: more than one licence is a choice


def scan():
    checkout_now()
    info, index, now = past_files(LOCK.search, lockfile)
    kev, found, licenses = load_kev(), [], []
    # Trivy skips a folder "dev" at the top of what it scans, so it starts one folder higher and gets the other half as --skip-dirs
    pip = ["--file-patterns", r"pip:(^|/)requirements[^/]*\.txt$", "--file-patterns", r"pip:(^|/)requirements/[^/]+\.txt$"]
    reports = [trivy("fs", ".", "trivy-now", "--scanners", "vuln,license", "--skip-dirs", "past", *pip)]
    if info:   # offline: no Maven Central request for each old pom.xml version
        reports.append(trivy("fs", ".", "trivy-past", "--scanners", "vuln,license", "--skip-dirs", "now", "--offline-scan", *pip))
    for report in reports:
        for target, v, cve, f in kev_hits(report, kev):
            found.append(dict(f, **place(target, info, index, now), key=(cve, v["PkgName"], v.get("InstalledVersion"))))
        for r in report.get("Results") or []:
            for lic in r.get("Licenses") or []:
                if lic.get("Severity") in ("CRITICAL", "HIGH"):   # Trivy: forbidden or restricted
                    target = next((t for t in (lic.get("FilePath"), r["Target"]) if t and os.path.exists(f"{TMP}/tree/{t}")), None)
                    if target:
                        at = place(target, info, index, now)
                        licenses.append(dict(at, control="C-02", rule=lic["Name"], detail=f"{lic.get('PkgName') or at['file']}, category {lic.get('Category', '-')}",
                                             key=(lic["Name"], lic.get("PkgName"))))
    without = {}   # packages that Trivy lists without a licence
    for report in reports:
        for r in report.get("Results") or []:
            for p in r.get("Packages") or []:
                if r["Class"] == "lang-pkgs" and not p.get("Licenses") and p.get("Relationship") not in ("root", "workspace"):
                    without.setdefault((SYSTEMS.get(r["Type"], ""), p["Name"], p.get("Version", "")), set()).add(r["Target"])
    ask, down = [k for k in without if k[0]], []
    with ThreadPoolExecutor(16) as pool:
        known = {k: v for k, v in zip(ask, pool.map(lambda k: licence(k, down), ask)) if v[0]}
    for k, (names, source) in known.items():
        if all(RESTRICTIVE.search(one) for one in names.split(" OR ")):   # "MIT OR GPL-3.0" is free to choose
            licenses += [dict(place(t, info, index, now), control="C-02", rule=names, detail=f"{k[1]}, licence from {source}", key=(names, k[1])) for t in sorted(without[k])]
    unknown = {f"{name} {version}" for (system, name, version), targets in without.items() if (system, name, version) not in known
               and not (system == "npm" and all(t.startswith("past/") for t in targets) and removed(name, down))}
    findings = merge(found + licenses, lambda f: (f["control"], f["file"], f["key"]))
    for f in findings:
        del f["key"]
    trivy_run("fs", "--format", "cyclonedx", "--output", f"{OUT}/sbom.cdx.json", "--skip-dirs", "past", *pip, ".")
    with open(f"{OUT}/sbom.cdx.json") as fh:
        sbom = fh.read().replace('"now/', '"')
    with open(f"{OUT}/sbom.cdx.json", "w") as fh:
        fh.write(sbom)
    parts = [c for c in json.loads(sbom).get("components") or [] if c.get("type") == "library"]
    # What Trivy could not check
    given, loose, bare, binaries = [], [], [], []
    for p in [f"now/{p}" for p in now if LOCK.search(p)] + past_paths():
        with open(f"{TMP}/tree/{p}", "rb") as fh:
            body = fh.read()
        if lockfile(p, body):
            given.append(p)
            if p.endswith(".txt") and re.search(rb"(?m)^[ \t]*[A-Za-z](?!.*==)", body):
                loose.append(p)
    every, blobs, order, locked = history(lambda p: MANIFEST.search(p) or BINARY.search(p) or LOCK.search(p)), Blobs(), {}, {}
    for (p, _), (commit, _) in every.items():   # oldest first
        order.setdefault(commit, len(order))
        if LOCK.search(p):
            locked.setdefault(p, order[commit])
    for (p, blob), (commit, _) in every.items():
        current = now.get(p) == blob
        at, (folder, _, name) = f"now/{p}" if current else f"past/-/{p}", p.rpartition("/")
        if BINARY.search(p):
            binaries.append(at)
        for pattern, locks, uses in NEEDS:
            if re.fullmatch(pattern, name) and "node_modules/" not in p and re.search(uses, blobs.read(blob)):
                parents = [folder] + [folder.rsplit("/", i)[0] for i in range(1, folder.count("/") + 1)] + [""]
                near = [f"{d}/{lock}" if d else lock for d in parents for lock in locks]
                if not any(lock in now if current else locked.get(lock, len(order)) <= order[commit] for lock in near):
                    bare.append(at)
    read = {target for report in reports for target in report["read"]}
    gaps = left_out(["C-01", "C-02", "C-03"], "No lockfile, so Trivy cannot read the versions", bare)
    gaps += left_out(["C-01", "C-02"], "Packages without an exact version (==) are skipped", loose)
    gaps += left_out(["C-01", "C-02"], "Trivy found no package (broken, empty or not supported)", [p for p in given if p not in read and p not in loose])
    gaps += left_out(["C-01", "C-02"], "Libraries committed as binaries are not checked", binaries)
    if unknown:
        gaps.append(gap(["C-02"], f"No licence in the lockfile or a public registry, {len(unknown)} package(s): {some(unknown)}"))
    if down:
        gaps.append(gap(["C-02"], f"{len(down)} licence lookup(s) got no answer, run the gate again"))
    save("sca", findings, gaps, dict(scope(), sbom=len(parts)), lambda t: place(t, info, index, now))

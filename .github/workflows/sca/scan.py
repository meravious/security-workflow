"""SCA: Trivy."""
import json, os, re
from common import NOW, OUT, TMP, checkout_now, gap, merge, past_files, place, run, save, scope, some
from trivy import kev_hits, load_kev, trivy

LOCK = re.compile(r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|requirements\.txt|Pipfile\.lock|poetry\.lock|uv\.lock|Gemfile\.lock|composer\.lock|"
                  r"Cargo\.lock|go\.mod|pom\.xml|[^/]*gradle\.lockfile|build\.sbt\.lock|packages\.lock\.json|packages\.config|[^/]+\.deps\.json|[^/]*Packages\.props|"
                  r"conan\.lock|mix\.lock|pubspec\.lock|Podfile\.lock|Package\.resolved|environment\.ya?ml)$")
NEEDS = [(r"package\.json", ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"), rb'"(dev|peer|optional)?[dD]ependencies"\s*:\s*\{\s*"'),
         (r"[^/]+\.(cs|vb|fs)proj", ("packages.lock.json", "packages.config", "Directory.Packages.props"), rb"<PackageReference"),
         (r"build\.gradle(\.kts)?", ("gradle.lockfile",), rb"\bdependencies\b"),
         (r"pyproject\.toml", ("poetry.lock", "uv.lock", "requirements.txt"), rb"dependencies"),
         (r"Pipfile", ("Pipfile.lock",), b""), (r"Gemfile", ("Gemfile.lock",), b""), (r"composer\.json", ("composer.lock",), rb'"require'),
         (r"Cargo\.toml", ("Cargo.lock",), rb"dependencies\]"), (r"conanfile\.(txt|py)", ("conan.lock",), b""), (r"vcpkg\.json", (), rb'"dependencies"'),
         (r"Package\.swift", ("Package.resolved",), rb"\.package\("), (r"Podfile", ("Podfile.lock",), b""), (r"pubspec\.yaml", ("pubspec.lock",), b"")]


def scan():
    checkout_now()
    info, index, now = past_files(LOCK.search)
    kev, found, licenses = load_kev(), [], []
    reports = [trivy("fs", "now", "trivy-now", "--scanners", "vuln,license")]
    if info:   # offline: no Maven Central request for each old pom.xml version
        reports.append(trivy("fs", "past", "trivy-past", "--scanners", "vuln,license", "--offline-scan"))
    for prefix, report in zip(("now", "past"), reports):
        for target, v, cve, f in kev_hits(report, kev):
            found.append(dict(f, **place(f"{prefix}/{target}", info, index, now), key=(cve, v["PkgName"], v.get("InstalledVersion"))))
        for r in report.get("Results") or []:
            for lic in r.get("Licenses") or []:
                if lic.get("Severity") in ("CRITICAL", "HIGH"):   # Trivy: forbidden or restricted
                    target = lic.get("FilePath") or r["Target"]
                    if not os.path.exists(f"{TMP}/tree/{prefix}/{target}"):
                        target = r["Target"]
                    if not os.path.exists(f"{TMP}/tree/{prefix}/{target}") and prefix == "past":
                        continue
                    licenses.append(dict(place(f"{prefix}/{target}", info, index, now), control="C-02", rule=lic["Name"],
                                         detail=f"{lic.get('PkgName') or target}, category {lic.get('Category', '-')}", key=(lic["Name"], lic.get("PkgName"))))
    findings = merge(found + licenses, lambda f: (f["control"], f["file"], f["key"]))
    for f in findings:
        del f["key"]
    run("trivy", "fs", "--quiet", "--timeout", "5h", "--format", "cyclonedx", "--output", f"{OUT}/sbom.cdx.json", "now", cwd=f"{TMP}/tree")
    with open(f"{OUT}/sbom.cdx.json") as fh:
        parts = [c for c in json.load(fh).get("components") or [] if c.get("type") == "library"]
    gaps, names = [], set(now)
    for pattern, locks, uses in NEEDS:
        bare = []
        for p in now:
            folder, _, name = p.rpartition("/")
            if not re.fullmatch(pattern, name) or "node_modules/" in p:
                continue
            with open(f"{NOW}/{p}", "rb") as fh:
                if not re.search(uses, fh.read()):
                    continue
            parents = [folder] + [folder.rsplit("/", i)[0] for i in range(1, folder.count("/") + 1)] + [""]
            if not any((f"{d}/{lock}" if d else lock) in names for d in parents for lock in locks):
                bare.append(p)
        if bare:
            gaps.append(gap(["C-01", "C-02", "C-03"], f"No lockfile, so Trivy cannot read the versions: {some(bare)}"))
    loose = []
    for p in now:
        if p.rsplit("/", 1)[-1] == "requirements.txt":
            with open(f"{NOW}/{p}", errors="replace") as fh:
                if any(re.match(r"\s*[A-Za-z]", row) and "==" not in row for row in fh):
                    loose.append(p)
    if loose:
        gaps.append(gap(["C-01", "C-02"], f"Packages without an exact version (==) are skipped: {some(loose)}"))
    binaries = [p for p in now if re.search(r"\.(jar|war|dll|so|a|lib|dylib|whl|nupkg)$", p)]
    if binaries:
        gaps.append(gap(["C-01", "C-02"], f"{len(binaries)} library file(s) committed as binaries, not checked: {some(binaries, 3)}"))
    save("sca", findings, gaps, dict(scope(), sbom=len(parts)))

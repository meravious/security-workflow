"""Trivy and the CISA KEV list, used by the sca, container and iac gates."""
import json, os, re, urllib.request
from common import E, RAW, TMP, clean, run

KEV_URLS = ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"]


def load_kev():
    for url in KEV_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "security-baseline-scan"})
            items = json.load(urllib.request.urlopen(req, timeout=60))["vulnerabilities"]
            if len(items) > 1000:
                print(f"CISA KEV list: {len(items)} CVEs")
                return {i["cveID"]: i for i in items}
        except Exception as error:
            print(f"::warning::CISA KEV list not read from {url}: {clean(error)}")
    raise SystemExit("::error::no CISA KEV list, so no CVE can be checked")


def kev_hits(report, kev):
    for r in report.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            cve = next((i for i in [v["VulnerabilityID"], *(v.get("VendorIDs") or [])] if i in kev), None)
            if cve:
                yield r["Target"], v, cve, {
                    "control": "C-01", "rule": cve, "detail": f"{v['PkgName']} {v.get('InstalledVersion', '')}, fixed in {v.get('FixedVersion') or 'no fix listed'}, "
                    f"in KEV since {kev[cve]['dateAdded']}, ransomware use: {kev[cve]['knownRansomwareCampaignUse']}"}


def trivy_run(kind, *args, **kw):
    """Trivy from its pinned image: same paths inside and outside, files owned by this user, one database folder for all calls of the job."""
    cache, sock = f"{TMP}/trivy-cache", "/var/run/docker.sock"
    os.makedirs(cache, exist_ok=True)
    local = kind == "image" and "remote" not in args   # only an image built on this machine needs the Docker socket
    run("docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{TMP}:{TMP}", "-w", f"{TMP}/tree",
        *(["-v", f"{sock}:{sock}", "--group-add", os.stat(sock).st_gid] if local else []),
        E("TRIVY_IMAGE"), kind, "--cache-dir", cache, *([] if kind == "config" else ["--quiet"]), "--timeout", "5h", *args, **kw)


def trivy(kind, target, name, *extra):
    log = f"{RAW}/{name}.log"
    try:
        with open(log, "w") as fh:
            trivy_run(kind, "--format", "json", "--output", f"{RAW}/{name}.json", *extra, target, stderr=fh)
    finally:
        with open(log, errors="replace") as fh:
            messages = fh.read()
        print(messages, end="")
    trivy_run("convert", "--format", "sarif", "--output", f"{RAW}/{name}.sarif", f"{RAW}/{name}.json")
    with open(f"{RAW}/{name}.json") as fh:
        report = json.load(fh)
    # Trivy names each file it read as a target. A Terraform file, module or chart that it cannot read is only in its messages.
    report["read"] = {r["Target"] for r in report.get("Results") or []}
    report["broken"] = set(re.findall(r'(?:Error parsing file|Skipping chart|Failed to load module).*?(?:file_path|loc)="([^":]+)', messages))
    report["ignored"] = set(re.findall(r'Ignore finding.*?range="?([^\s":]+)', messages))
    return report

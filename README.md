# security-workflow

Reusable GitHub workflows that scan the main branch of the repository that calls them: all code, and every older version in its git history. `security-baseline-findings-scan.yaml` is different, see [All in one file](#all-in-one-file).
Main means the default branch of that repository. Other branches, tags and open pull requests are not scanned.
They start by hand only.

There are three versions. Each stands alone: one YAML file, and one folder with its scripts and rules.

| Version | Rules | Files |
|---|---|---|
| `our-rules-scan.yaml` | Our own rule files for Gitleaks, Semgrep and Trivy, and the Semgrep packs | `our-rules-scan/` |
| `public-rules-scan.yaml` | Public rules only, chosen by the descriptions of the gate pages | `public-rules-scan/` |
| `security-baseline-findings-scan.yaml` | Every public rule of the tools, not filtered | None: all in the YAML file |

| Gate | Tools |
|---|---|
| `secrets` | Gitleaks, TruffleHog. `security-baseline-findings-scan.yaml` also uses Trivy |
| `sast` | Semgrep |
| `sca` | Trivy, CISA KEV list, PyPI, deps.dev and Maven Central (licences) |
| `container` | Trivy |
| `iac` | Trivy. `public-rules-scan.yaml` also uses Checkov (IAM admin policies) |

## Use it in another repository

Add this file as `.github/workflows/public-rules-scan.yaml` on the default branch. For the other rules, replace `public-rules-scan` with `our-rules-scan`. `security-baseline-findings-scan` has its own file, see [All in one file](#all-in-one-file):

```yaml
name: Public rules scan
run-name: "Public rules scan: ${{ inputs.gates }}"
on:
  workflow_dispatch:
    inputs:
      gates:
        description: "all, or one or more of: secrets, sast, sca, container, iac (example: secrets,sca)"
        type: string
        default: all
permissions:
  contents: read
jobs:
  scan:
    uses: meravious/security-workflow/.github/workflows/public-rules-scan.yaml@COMMIT_SHA
    with:
      gates: ${{ inputs.gates }}
```

Replace `COMMIT_SHA` with the full SHA of a commit in this repository.
GitHub shows the "Run workflow" button once the file is on the default branch.

## Choose the gates

Type `all` (the default), or one or more gate names separated by commas, for example `secrets,sca`.

## Results of our-rules-scan and public-rules-scan

- The run page shows a summary: what each gate found, and what its tools could not read.
- The artifact (`our-rules-scan` or `public-rules-scan`) is one zip with that summary (`summary.md`) and a folder per gate. Each folder has two JSON files, both in SARIF 2.1.0:
  - `<gate>.sarif.json`: our report. Only the controls of the gate, one result per problem, and what was not covered.
  - `<gate>.raw.sarif.json`: every result of each tool, before our filter. One run per tool or scan target. Semgrep and Gitleaks only run the rules for the controls, so their raw results are limited to those. Code snippets are left out.
- The `sca` folder also has the SBOM (`sbom.cdx.json`, CycloneDX).
- "In code now" means the finding is in the newest commit of the main branch. "History only" means it is only in an older version.
- Findings do not fail the run. A scan that breaks does. Then the zip has the other gates, and the parts it is made of (`part-…`) stay next to it for "Re-run failed jobs".
- Secret values are not written to the log, the summary or the artifacts.
- Many lockfiles have no licences, so the `sca` gate looks them up on pypi.org (Python), api.deps.dev (npm, Maven, NuGet, Go, Cargo, RubyGems) and repo1.maven.org. For an npm package that only older code has, it asks registry.npmjs.org if npm removed it as malware; then its missing licence is not reported. This sends the names and versions of those packages there, also of private ones. A package without a known licence is named in the report.
- The `container` gate builds every Dockerfile, also each older version, with the files of the commit that brought it. The build runs on the runner and gets today's base image and packages. If it fails, only the base image is scanned. Older versions get 120 minutes in total, newest first (`OLD_BUILD_MINUTES`).
- A script without a file extension is scanned by the `sast` gate if its first line names the program (`#!/bin/bash`).
- `public-rules-scan.yaml` names its rules: the Semgrep packs (only rules for the four weaknesses), and a list of single rules sorted by what they find, for example "user input that reaches a file path". The list is there because many public rules have another CWE number, or none that fits.
- Known gaps of `public-rules-scan.yaml`, because no public rule finds them: in bash all but `eval` (each `eval` is listed, also harmless ones); Flask `send_file`, unless the argument has the name `filename`; IAM admin rights in an `inline_policy` block, in a policy file or in a CloudFormation managed policy; and some cases in C, C++, C# and Rust. The report names the languages without a rule, and the files with such IAM policies or with bash that uses a database or writes HTML.
- Known gaps of `our-rules-scan.yaml`: Trivy reads only the first `inline_policy` of a role. The report names the file.
- Not scanned: Git LFS files, submodules, Bicep, nested blocks in Terraform JSON (`.tf.json`), and files that a tool cannot read. The report names each case under "Not covered".

## All in one file

`security-baseline-findings-scan.yaml` does the five gates in one file, for a repository of any size. Add this file as `.github/workflows/security-baseline-findings-scan.yaml` on the default branch:

```yaml
name: Security Baseline Findings Scan

on:
  workflow_dispatch:
    inputs:
      gates:
        description: "all, or a list of: secrets, sast, sca, container, iac (example: secrets,iac)"
        type: string
        default: all
      gitleaks:
        description: "Gitleaks in the secrets gate: off is faster, with fewer false positives"
        type: boolean
        default: true
      exclude_path:
        description: "Optional: files and folders that no tool scans, a list (example: docs/old,db/migrations/*.json)"
        type: string
        default: ""
      exclude_file_type:
        description: "Optional: file types that no tool scans, a list (example: svg,snap,min.js)"
        type: string
        default: ""
      live_test:
        description: "Test the secrets found online: each is used at its provider"
        type: boolean
        default: false

permissions:
  contents: read

jobs:
  scan:
    uses: meravious/security-workflow/.github/workflows/security-baseline-findings-scan.yaml@COMMIT_SHA
    with:
      gates: ${{ inputs.gates }}
      gitleaks: ${{ inputs.gitleaks }}
      exclude_path: ${{ inputs.exclude_path }}
      exclude_file_type: ${{ inputs.exclude_file_type }}
      live_test: ${{ inputs.live_test }}
```

Or copy `security-baseline-findings-scan.yaml` itself to `.github/workflows/` of the repository: it needs no other file.

- `gates`: `all` (the default), or a list, for example `secrets,iac`. Only the jobs and reports of these gates are made. The summary names the gates.
- `gitleaks` (on by default): Gitleaks in the `secrets` gate. Off is faster and gives fewer false positives, but a secret that only Gitleaks knows is missed.
- `exclude_path`: files and folders that no tool scans, for example `docs/old,db/migrations/*.json`.
- `exclude_file_type`: file types that no tool scans, for example `svg,snap,min.js`. `svg`, `.svg` and `*.svg` mean the same. Upper and lower case count: `svg` does not leave out `A.SVG`.
- The three lists are separated by commas. The summary names what was not scanned. Both exclude lists are optional and never stop a scan: a path or type that matches no file gives a warning, and an entry that means everything (`*`) or leaves the repository (`../x`) is ignored with a warning. A character such as a space or a bracket counts as any one character. A wrong gate name stops the run before any tool starts.
- `live_test` (off by default) tests each secret TruffleHog finds at its provider, and marks a working one `LIVE`. This uses the secret from the runner. Private keys are never tested.
- `secrets` reads every commit of all branches: TruffleHog in one job, Trivy and Gitleaks in one job each per 100 branches (at most 20), each with an equal part of the commits. The other gates scan the latest code of the default branch, no old commits.
- `sast` runs one Semgrep job per 2,000 files (at most 20), each with an equal part of the files. Semgrep reads each file on its own, so the jobs together find the same as one job. A file that needs more than 3 GB of memory is given up, and the scan goes on.
- Semgrep and Gitleaks skip files of more than 5 MB, such as database snapshots: Semgrep needs more memory for them than a runner has. Trivy and TruffleHog read them for secrets. A warning and the summary say so.
- The result is one zip, `<organization>_<repository>_<date of the scan>`, for example `my-org_my-repo_2026-12-28` (UTC), with a folder per tool and type of scan: `<organization>_<repository>_<tool>_<type of scan>`, for example `my-org_my-repo_trivy_secrets`. If a user owns the repository, both names start with the repository. During the run GitHub also lists a `part-…` zip per job; the last job deletes them when every job is green.
- `summary.md` in the zip, also on the run page, is one table for all jobs: the results of each report per severity, one row for all jobs of a tool, and the total. Trivy names the severity (unknown is info). Semgrep: `ERROR` is high, `WARNING` medium, `INFO` low; no public rule is critical. Gitleaks and TruffleHog name none: a secret is high, a `LIVE` one critical.
- Findings do not fail the run. A scan that breaks does: then the zip has the reports of the other scans, the summary says that results are missing, and the `part-…` zips stay for "Re-run failed jobs". To run a green scan again, use "Re-run all jobs". After a re-run the name of the zip ends with the number of the attempt, for example `my-org_my-repo_2026-12-28_2`, and the zip of the attempt before is deleted.
- The summary lists what was not fully scanned: images that did not build, and the files where Semgrep stopped a rule (`Timeout`), could not read a part (`Syntax error`) or needed too much memory.
- Every job scans the same commit of the default branch, also if somebody pushes during the run.
- Before any tool runs, the job `Verify the tools` checks the SHA of every tool image, and the signature (with cosign) of the two tools whose makers sign: Trivy (its image) and TruffleHog (its release: the program in the image must be the same). Gitleaks and Semgrep do not sign their images, so there it is the SHA only. If a check fails, the scan does not start.
- The `container` gate builds each Dockerfile of the latest code and scans the image. It deletes each image and the build cache before the next build, to save disk space. A Dockerfile that does not build is named in the summary. After two hours no new build gets time.
- Trivy's usage data and the version checks of Trivy and Semgrep are off.
- Every public rule of the tools is on, and no rule of ours: Semgrep's whole registry (`r/all`), all Gitleaks and TruffleHog rules, and all Trivy checks, also the deprecated ones, secrets, development dependencies and licence texts. Expect a lot of noise, such as style rules.
- The output is not filtered to the controls. A path is the path in the repository. A secret from Git is at `history/<branch>-<commit>/<file>`: the commit that brought it, and a branch that has it (the default branch if it can, `/` in a branch name becomes `_`). Terraform admin policies written as JSON are in the `sast` report. For a licence in a source file, the path is in the message.
- Only in the other two: the filter to the controls, the CISA KEV filter, licences that are not in the lockfile, the base image of a Dockerfile that does not build, findings in old commits other than secrets, and the "Not covered" list.

## Files

All in `.github/workflows/`:

| Path | What it holds |
|---|---|
| `our-rules-scan.yaml`, `public-rules-scan.yaml` | The jobs, the tool versions, the pinned actions and the public Semgrep rules |
| `security-baseline-findings-scan.yaml` | The five gates in one file |
| `our-rules-scan/`, `public-rules-scan/` | A folder per gate with its script (`scan.py`), and `common/` with what the gates share |
| `our-rules-scan/secrets/gitleaks.toml`, `sast/semgrep-rules.yml`, `iac/gate_iam_admin.rego` | Our own rules |

`common/`, `sca/` and `container/` are the same in both folders: change both.

Each job gets these files from this repository, at the commit the caller pinned. This repository must stay public: a job cannot read them from a private one.

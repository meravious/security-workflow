# security-workflow

One reusable GitHub workflow that scans the main branch of the repository that calls it: all code, and every older version in its git history.
Main means the default branch of that repository. Other branches, tags and open pull requests are not scanned.
It starts by hand only.

| Gate | Tools |
|---|---|
| `secrets` | Gitleaks, TruffleHog |
| `sast` | Semgrep |
| `sca` | Trivy, CISA KEV list, PyPI, deps.dev and Maven Central (licences) |
| `container` | Trivy |
| `iac` | Trivy, Semgrep (IAM admin policies) |

## Use it in another repository

Add this file as `.github/workflows/security-baseline.yaml` on the default branch:

```yaml
name: Security baseline scan
run-name: "Security baseline scan: ${{ inputs.gates }}"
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
  baseline:
    uses: meravious/security-workflow/.github/workflows/security-baseline-scan.yaml@COMMIT_SHA
    with:
      gates: ${{ inputs.gates }}
```

Replace `COMMIT_SHA` with the full SHA of a commit in this repository.
GitHub shows the "Run workflow" button once the file is on the default branch.

## Choose the gates

Type `all` (the default), or one or more gate names separated by commas, for example `secrets,sca`.

## Results

- The run page shows a summary: what each gate found, and what its tools could not read.
- The artifact `security-baseline` is one zip with that summary (`summary.md`) and a folder per gate. Each folder has two JSON files, both in SARIF 2.1.0:
  - `<gate>.sarif.json`: our report. Only the controls of the gate, one result per problem, and what was not covered.
  - `<gate>.raw.sarif.json`: every result of each tool, before our filter. One run per tool or scan target. Semgrep and Gitleaks only run the rules for the controls, so their raw results are limited to those. Code snippets are left out.
- The `sca` folder also has the SBOM (`sbom.cdx.json`, CycloneDX).
- "In code now" means the finding is in the newest commit of the main branch. "History only" means it is only in an older version.
- Findings do not fail the run. A scan that breaks does. Then the zip has the other gates, and the parts it is made of (`baseline-<gate>`) stay next to it for "Re-run failed jobs".
- Secret values are not written to the log, the summary or the artifacts.
- Many lockfiles have no licences, so the `sca` gate looks them up on pypi.org (Python), api.deps.dev (npm, Maven, NuGet, Go, Cargo, RubyGems) and repo1.maven.org. This sends the names and versions of those packages there, also of private ones. A package without a known licence is named in the report.
- The `container` gate builds every Dockerfile, also each older version, with the files of the commit that brought it. The build runs on the runner and gets today's base image and packages. If it fails, only the base image is scanned. Older versions get 120 minutes in total, newest first (`OLD_BUILD_MINUTES`).
- A script without a file extension is scanned by the `sast` gate if its first line names the program (`#!/bin/bash`).
- Only public rules of the tools are used, none of our own, and only those for the controls of each gate. `security-baseline-scan.yaml` names them.
- Known gaps, because no public rule finds them: bash, except `eval` (each `eval` is listed, also harmless ones); Flask `send_file`; IAM admin rights in an `aws_iam_policy_document`, an `inline_policy`, a text or CloudFormation; and some cases in C, C++, C#, Go, Java, Kotlin and Rust. The report names the languages without a rule and the files with such IAM policies.
- Not scanned: Git LFS files, submodules, Bicep, nested blocks in Terraform JSON (`.tf.json`), and files that a tool cannot read. The report names each case under "Not covered".

## All in one file

`aio-scan.yaml` does the five gates in one job, without any other file: copy it to `.github/workflows/` of a repository, or call it like the workflow above.

- The artifact `aio-scan` is one flat zip: `<gate>-<tool>.sarif`, one `container-image-<Dockerfile>.sarif` per built image, `sca-sbom.cdx.json` and `summary.md`.
- Every public rule of the tools is on, and no rule of ours: Semgrep's whole registry (`r/all`), all Gitleaks and TruffleHog rules, and all Trivy checks, also the deprecated ones, secrets, development dependencies and licence texts. Expect a lot of noise: style rules, and the same problem in several old versions listed for each.
- The output is not filtered to the controls. `history/<commit>/` in a path is an older version. Terraform admin policies written as JSON are in the `sast` report. For a licence in a source file, the path is in the message.
- Only in `security-baseline-scan.yaml`: the filter to the controls, the CISA KEV filter, licences that are not in the lockfile, the base image of a Dockerfile that does not build, old Terraform and Helm code where only another file changed, and the "Not covered" list.

## Files

All in `.github/workflows/`:

| Path | What it holds |
|---|---|
| `security-baseline-scan.yaml` | The jobs, the tool versions, the Semgrep rules and the pinned actions |
| `aio-scan.yaml` | The five gates in one file, uses none of the folders below |
| `secrets/` | `scan.py` |
| `sast/` | `scan.py` |
| `sca/` | `scan.py` |
| `container/` | `scan.py` |
| `iac/` | `scan.py` |
| `common/` | What the gates share: start (`run.py`), check of the input (`plan.py`), getting the main branch (`fetch.py`), Trivy and the CISA KEV list (`trivy.py`), Semgrep with public rules (`semgrep.py`), the two SARIF reports (`sarif.py`), summary page (`report.py`), helpers (`common.py`) |

Each job gets these files from this repository, at the commit the caller pinned. This repository must stay public: a job cannot read them from a private one.

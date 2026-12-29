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
| `secrets` | Gitleaks, TruffleHog |
| `sast` | Semgrep |
| `sca` | Trivy, CISA KEV list, PyPI, deps.dev and Maven Central (licences) |
| `container` | Trivy |
| `iac` | Trivy. `public-rules-scan.yaml` also uses Checkov (IAM admin policies) |

## Use it in another repository

Add this file as `.github/workflows/public-rules-scan.yaml` on the default branch. For another version, replace `public-rules-scan` with `our-rules-scan` or `security-baseline-findings-scan`:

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

`security-baseline-findings-scan.yaml` does the five gates in one file, without any other file: copy it to `.github/workflows/` of a repository, or call it like the workflow above.

- `secrets` reads every commit of all branches. The other gates scan all current code of the branch the run is started on, no old commits.
- The artifact is one zip, `<organization>_<repository>_<date of the scan>`, for example `my-org_my-repo_2026-12-28` (UTC), with a folder per tool and type of scan: `<organization>_<repository>_<tool>_<type of scan>`, for example `my-org_my-repo_gitleaks_secrets`. If a user owns the repository, both names start with the repository. `summary.md` is next to the folders.
- `summary.md` and the run page count the results of each report per severity. Trivy names it (unknown is info). Semgrep: `ERROR` is high, `WARNING` medium, `INFO` low; no public rule is critical. Gitleaks and TruffleHog name none: a secret is high, a `LIVE` one critical.
- Before any tool runs, the job `Verify the tools` checks the SHA of every tool image, and the signature (with cosign) of the two tools whose makers sign: Trivy (its image) and TruffleHog (its release: the program in the image must be the same). Gitleaks and Semgrep do not sign their images, so for them it is the SHA only. If a check fails, the scan does not start.
- `live_test` (off by default) tests each secret found at its provider, and marks a working one `LIVE` in the TruffleHog report. This uses the secret from the runner. Private keys are never tested. To offer the choice in a calling workflow, add a `live_test` input of `type: boolean` and pass it on under `with:`.
- Trivy's usage data and the version checks of Trivy and Semgrep are off.
- Every public rule of the tools is on, and no rule of ours: Semgrep's whole registry (`r/all`), all Gitleaks and TruffleHog rules, and all Trivy checks, also the deprecated ones, secrets, development dependencies and licence texts. Expect a lot of noise, such as style rules.
- The output is not filtered to the controls. `code/` in a path is the current code. A secret from Git is at `history/<branch>-<commit>/<file>`: the commit that brought it, and a branch that has it (the current branch if it can, `/` in a branch name becomes `_`). Terraform admin policies written as JSON are in the `sast` report. For a licence in a source file, the path is in the message.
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

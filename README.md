# security-workflow

One reusable GitHub workflow that scans the main branch of the repository that calls it: all code, and every older version in its git history.
Main means the default branch of that repository. Other branches, tags and open pull requests are not scanned.
It starts by hand only.

| Gate | Tools |
|---|---|
| `secrets` | Gitleaks, TruffleHog |
| `sast` | Semgrep |
| `sca` | Trivy, CISA KEV list |
| `container` | Trivy |
| `iac` | Trivy |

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
- The report is one JSON file per gate: `<gate>.json` in the artifact `baseline-<gate>`, for example `secrets.json` in `baseline-secrets`. The `sca` gate also has the SBOM (`sbom.cdx.json`).
- "In code now" means the finding is in the newest commit of the main branch. "History only" means it is only in an older version.
- Findings do not fail the run. A scan that breaks does.
- Secret values are not written to the log, the summary or the artifacts.

## Files

| File | What it does |
|---|---|
| `.github/workflows/security-baseline-scan.yaml` | The jobs, the tool versions and the pinned actions |
| `scan/run.py` | Starts one part |
| `scan/plan.py` | Checks the start and the gate names |
| `scan/fetch.py` | Gets the main branch with its history |
| `scan/gates/` | One script per gate |
| `scan/trivy.py` | Trivy and the CISA KEV list, for the three Trivy gates |
| `scan/common.py` | Shared functions |
| `scan/report.py` | The summary page |
| `scan/rules/` | Gitleaks, Semgrep and Trivy rules |

Each job gets these files from this repository, at the commit the caller pinned. This repository must stay public: a job cannot read them from a private one.

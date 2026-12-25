# security-workflow

One reusable GitHub workflow that scans all code and all git history of the repository that calls it.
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
- "In code now" means the finding is in the commit the run started on. "History only" means it is in an older commit, another branch, a tag or a pull request.
- Findings do not fail the run. A scan that breaks does.
- Secret values are not written to the log, the summary or the artifacts.

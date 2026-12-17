# XWatch in any CI

Each folder holds a ready-to-copy setup that runs the XWatch container image (`ghcr.io/xtarwall/xwatch`), so the CI
needs no Node. Every template scans the change (`xwatch scan --base <target>`), writes SARIF and a Markdown summary,
and fails the job only on a Confirmed finding (a proven exploit).

| CI | File | Status |
|---|---|---|
| GitHub Actions | the XWatch Action (`uses: xtarwall/xwatch@…`, see the main README) | tested (runs on this repo's pull requests) |
| GitLab CI | `gitlab/.gitlab-ci.yml` | setup shown for |
| Bitbucket Pipelines | `bitbucket/bitbucket-pipelines.yml` | setup shown for |
| Azure Pipelines | `azure-pipelines/azure-pipelines.yml` | setup shown for |
| AWS CodeBuild / CodePipeline | `codebuild/buildspec.yml` | setup shown for |
| Google Cloud Build | `cloudbuild/cloudbuild.yaml` | setup shown for |
| Jenkins | `jenkins/Jenkinsfile` | setup shown for |
| CircleCI | `circleci/config.yml` | setup shown for |

"Setup shown for" means the file is checked against that CI's published schema where one exists (the
`CI templates` workflow), and the image it runs is smoke-tested on every change, but the template itself has not yet
run inside that CI. A row becomes "tested" only after it really ran there.

**Pin the image by digest.** Each template carries `ghcr.io/xtarwall/xwatch:0@sha256:REPLACE_WITH_RELEASE_DIGEST`.
Replace it with the line printed by the release (the "XWatch image" job summary, and `xwatch-image-digest.txt` on the
GitHub Release). Check where it came from with
`gh attestation verify oci://ghcr.io/xtarwall/xwatch:<version>@sha256:<digest> --repo xtarwall/xwatch`.

**Who runs it.** No template scans as root. XWatch runs git with no global or system git config, so git's "dubious
ownership" guard applies: either the scan runs as the user who owns the checkout (Azure, CircleCI, Jenkins: `--user
"$(id -u):$(id -g)"` or the agent's own user; Cloud Build: the checkout is handed to the image's uid 10001), or the scan
runs as the image's uid 10001 with `XWATCH_TRUST_REPO_OWNER=1`, which trusts that one checkout (GitLab, Bitbucket,
CodeBuild). Any `git fetch` of the base branch runs before the scan, as the CI's own user.

**The base.** Every template scans against the pull request's target and stops (instead of passing on an empty change)
when that base already contains HEAD.

**Network and tokens.** XWatch's git calls never receive the CI's tokens (its git environment is minimal), but the
scanner process can see whatever the CI puts in its environment.

| CI | Network during the scan | Tokens in the scan's environment |
|---|---|---|
| GitLab CI | on (the job's container; GitLab has no per-job switch) | `CI_JOB_TOKEN` (read access to the project) |
| Bitbucket Pipelines | off (`docker run --network none`); the fetch runs before, in the step | none passed into the container |
| Azure Pipelines | off (`--network none`); the fetch is the checkout | none passed into the container |
| AWS CodeBuild | on (the build container) | the project's service role (keep it minimal, see the file); source credentials off (`git-credential-helper: no`) |
| Google Cloud Build | on (the step's container) | the build's service account through the metadata server |
| Jenkins | on (the step fetches the target branch in the same container) | whatever the job's `environment` and credentials bindings add (none in this file) |
| CircleCI | off (`--network none`); the fetch runs before, on the machine | none passed into the container |

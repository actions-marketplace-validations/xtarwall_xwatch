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

**Who runs it.** XWatch runs git with no global or system git config, so git's "dubious ownership" guard cannot be
waved through with `safe.directory`: the user inside the container must own the checkout. The templates either run
the image as the CI's own user (`docker run --user "$(id -u):$(id -g)"`) or say which user to run as.

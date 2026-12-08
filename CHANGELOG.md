# Changelog

## Unreleased

### Added

- Add `image-scan/prescan`, which scans the base images of a Dockerfile from their registry before the build, and optionally the lockfiles of the source (`source`), so a vulnerable base fails in seconds instead of after the build. Findings of any image, the runtime base and the builder images alike, fail (`enforce`), those of the source are advisory unless `enforce-source`

### Changed

- Rework the `image-scan/gate` pull request comment: a title naming the image (without digest) and the count per severity, the CVE table with each CVE linked to its scanner page, and a footer with the short digest and a link to the full report of the run. The scanner's own report is no longer embedded in the comment (its unbalanced HTML leaked out of the collapsed block), it stays in the job summary
- A clean run over the comment of an earlier failing run now says the vulnerabilities are fixed and keeps that earlier report below, collapsed

### Fixed

- Show the installed version in the `Installed` column of the CVE tables, it showed the affected range (like `<1.38.0-r9`). Percent-encoded purl versions are decoded

### Security

- Accept two new high findings of the `ghcr.io/streamingfast/image-scan` scanner image through `.github/vex/image-scan.openvex.json`, neither has a fix it can take yet: `CVE-2026-140044` (busybox, the flaw is the `busybox-extras-openrc` httpd service, not installed) and `GHSA-8r27-mm5g-38ww` (`blakesmith/ar` vendored in the Docker Scout CLI, a panic on a crafted `.deb` of the scanned image). They failed the self-scan of the image build and blocked the release of the changes above

## v1.7.0

### Changed

- Bump the actions used by `sdlc-checks`: `actions/checkout` v6 to v7 and `advanced-security/secret-scanning-review-action` v2.2.8 to v3 (certifi and urllib3 security updates). The secret scanning review runs with `fail-closed: true` (the v3 default, set explicitly): a GitHub API error that prevents a complete review, such as a pull request with more than 250 commits read by a token without `Contents` read, or pull request comments the token cannot read, now fails the job instead of passing with a warning. The `SECRETS_ALERTS` token needs secret scanning alerts, `Contents` and pull requests read, and pull requests write for the summary comment
- Bump `actions/checkout` to v7 in the `README.md` examples and `actions/checkout`, `actions/setup-go`, `docker/setup-qemu-action`, `docker/setup-buildx-action`, `docker/login-action` and `docker/build-push-action` to their latest major in the `image-scan` image workflow. No input, output or behaviour change for callers of `@v1`

## v1.6.0

### Added

- Add `sdlc-checks`, dependency review and secret scanning of a pull request in one job. Inputs `dependency-review` (`true`, `warn-only`, `false`), `secret-scanning` (`true`, `false`) and `secrets-alerts-token`. High and critical advisories fail the job except under the path prefixes of the optional `.github/dependency-review-exclude-paths`

## v1.5.1

### Security

- Ship a clean `ghcr.io/streamingfast/image-scan` scanner image: it moved to Alpine 3.24 with dependency bumps (`klauspost/compress`), which takes its own critical/high findings from 30 to 0. The 7 highs that have no released fix yet are accepted per CVE through `.github/vex/image-scan.openvex.json`, read by the self-scan of the image build. `run.sh` pins the new digest, no input, output or behaviour change for callers of `@v1`

## v1.5.0

### Added

- `sfreleaser/prepare` registers QEMU emulation (`docker/setup-qemu-action@v4`, arm64) on an amd64 runner when `deb-smoke-test` is on in `.sfreleaser` or `args`, so the arm64 `.deb` is install-tested instead of skipped by sfreleaser (it skips what Docker cannot run). New `setup-qemu` input: `auto` (default), `true` or `false`. Projects without the smoke test pay nothing

### Changed

- Rewrite `image-scan/gate` and `image-scan/weekly` in Go and ship them as the `ghcr.io/streamingfast/image-scan` container image (the Go program and the pinned Docker Scout CLI, `linux/amd64` and `linux/arm64`), built and published by `.github/workflows/image-scan-image.yml`. Inputs, outputs, exit codes (0 clean, 2 findings never retried, 10 infrastructure failure after the retries), the pull request comment, the job summary, the skip audit issue, the weekly issues, the VEX suppression report and `promote-tags` by digest with the digest re-check behave as in `v1.4.3`: callers keep `@v1`
- Publish the `ghcr.io/streamingfast/image-scan` image as a **private** package and add the optional `pull-token` input (default `github.token`) to `image-scan/gate` and `image-scan/weekly` to pull it: the jobs of the callers need `permissions: packages: read` (already granted by `packages: write`) and their repository needs read access to the package (*Manage Actions access*)
- Run the actions with one `docker run` of a digest-pinned image (pulled with 3 attempts and a linear backoff) instead of a `docker/scout-cli` container started by bash scripts, which removes the Docker Hub login and pull of the scanner image from every attempt
- Retag `promote-tags` registry-side with the Docker config of the runner (mounted read-only), logins stored by `docker login` work (`ghcr.io`, `gcr.io` with an access token), credential helpers do not
- Fail an invalid `retries` at start, also when `scan-paths` skips the scan
- Read the files changed by a pull request for `scan-paths` as is (`git diff -z`), so file names with non-ASCII characters match

### Removed

- Remove the bash scripts and `image-scan/tests/run.sh` of `image-scan/`, ported to Go tests (`cd image-scan && go test ./...`), including the checks of `run.sh` that sat after its `exit` and never ran

## v1.4.3

### Fixed

- Fix the **Suppressed by VEX** report of `image-scan/gate` and `image-scan/weekly` (log, job summary, PR comment, weekly summary) showing the wrong justification when several VEX documents speak about the same CVE: the statement was picked by CVE id only, across all documents. It is now picked among the statements whose `products` match the scanned image (`pkg:oci/<repo>?repository_url=<registry>` with or without `@sha256:` digest and `tag`, `pkg:docker/<registry>/<repo>`, plain repository names), all of them when several match, each with the name of its VEX file. A CVE suppressed only by a statement of another image falls back to the CVE id match, marked `(statement not scoped to this image)`. What Scout suppresses is unchanged, inputs, outputs and exit codes too
- Fix the VEX example of the README, `pkg:docker/...` products never match an image named by Scout (`pkg:oci/<repo>?repository_url=<registry>`): add the `ghcr.io` and `gcr.io` forms and a "VEX loaded but nothing suppressed?" troubleshooting note

## v1.4.2

### Fixed

- Fix `sfreleaser/publish` skipping `build-workflow` when `sfreleaser release publish` fails after the tag is created (like a Homebrew tap pull request merge failure), the build now still starts on an existing tag so the image is built and scanned

## v1.4.1

### Changed

- Quiet the pull request comment of `image-scan/gate`. A clean scan posts nothing, and when an earlier failing run already left the comment it is updated to one line, `✅ Image scan: no critical/high vulnerabilities in <image> (<short digest>)`, with `, N accepted via VEX` and a collapsed list of the CVEs suppressed by `vex-location`. On findings (also in advisory mode) the CVE table comes first and the scanner report is in a collapsed `<details>` block. The job summary keeps the full report in every case, and a skipped scan still adds no comment

## v1.4.0

### Added

- Add the optional `vex-location` and `vex-author` inputs to `image-scan/gate` and `image-scan/weekly`, a per-CVE risk acceptance: a file or directory of OpenVEX documents of the caller repository is mounted read-only into the scanner and passed to `docker scout cves --vex-location`, so a `not_affected` statement suppresses its CVE (Scout ignores the other statuses, the gate warns about them, and about statements matching no finding any more). `vex-author` (default `.*`) replaces Scout's default that only accepts `docker.com` authors. The gate lists the suppressed CVEs with the justification, author and date of the statement in the log, the job summary and the PR comment, from a second scan without the documents. The weekly action opens no issue for a suppressed CVE and lists them in its summary
- Add the CVE table to `image-scan/gate`: on findings the log, the job summary and the PR comment name each CVE with its severity, package, installed version and fixed version (`no fix` when none) before the scanner report, read from a second scan in SARIF (best effort, a failure only warns)
- Add the optional `enforce` input (default `true`) and the `findings` output to `image-scan/gate`. With `enforce: false` (advisory mode) the scan and the report run as usual but findings are `::warning::`, the action exits 0 and `promote-tags` applies, `findings` is `true` for the caller to alert on. A scanner that cannot run still fails

## v1.3.0

### Added

- Add the optional `skip-reason` input and `skipped` output to `image-scan/gate`, an audited emergency bypass: on a `workflow_dispatch` run a non-blank reason skips the scan (`promote-tags` still applies) and is recorded in a warning, the job summary and a GitHub issue (labels `security` and `image-scan-skipped`, needs `issues: write`, a failure to open it only warns) with the image, digest, actor, reason, run URL and time. On any other event the reason is ignored, with a warning, and the scan runs

### Changed

- Change the `scanned` output of `image-scan/gate` to `false` when `skip-reason` skipped the scan

## v1.2.0

### Added

- Add the optional `promote-tags` input and `promoted` output to `image-scan/gate`: once the scan is clean, the tags (like the `tags` output of `docker/metadata-action`) are added to the scanned digest with `docker buildx imagetools create`, so a repository pushing a single multi-arch image can have the gate block the release tags. Nothing is promoted on findings or scanner failures

## v1.1.4

### Changed

- Change `sfreleaser/detect` and `sfreleaser/publish` to log the sfreleaser version they install (resolving `latest` to its tag), the download URL and how long it took, and `prepare` and `publish` to log which sfreleaser (version and path) they reuse when one is already installed

## v1.1.3

### Changed

- Change `sfreleaser/detect` and `sfreleaser/publish` to log the sfreleaser version they install (resolving `latest` to its tag), the download URL and how long it took, and `publish` to log which sfreleaser it reuses when one is already installed
- Change the sfreleaser download to retry 3 times with a 20s connect timeout and a 120s overall limit, instead of waiting on a stalled connection

## v1.1.2

### Security

- Stop mounting the runner's Docker socket in the `image-scan` scanner container: it runs as non-root and could not use it anyway, the image is pulled from the registry, so it must be pushed before the scan

## v1.1.1

### Fixed

- Fix `image-scan/gate` and `image-scan/weekly` always failing with `permission denied` when writing the report: the scanner container runs as a non-root user and could not open the runner's `0600` report file, the report is now captured from the container's stdout on the host

## v1.1.0

### Added

- Add `image-scan/gate`, a CVE gate for a built container image with a job summary, a pull request comment and `scan-paths` to skip pull requests that cannot change the image
- Add `image-scan/weekly`, a weekly scan of the latest release keeping one GitHub issue per critical/high CVE, with a `slack-message` output

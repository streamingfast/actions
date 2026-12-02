package gate_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/streamingfast/actions/image-scan/internal/gate"
	"github.com/streamingfast/actions/image-scan/internal/github"
	"github.com/streamingfast/actions/image-scan/internal/testutil"
)

const prescanDockerfile = `ARG ALPINE=3.24
FROM golang:1.26 AS build
RUN go build -o /app .
FROM alpine:${ALPINE}
COPY --from=build /app /app
`

const (
	runtimeBase = "registry://alpine:3.24"
	builderBase = "registry://golang:1.26"
)

// prescanHarness is a harness whose Dockerfile is written in a temporary directory.
func prescanHarness(t *testing.T, modify func(*gate.Config), options ...option) *harness {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "Dockerfile")
	require.NoError(t, os.WriteFile(path, []byte(prescanDockerfile), 0o644))
	return newHarness(t, append([]option{retries(1), config(func(c *gate.Config) {
		c.Prescan.Dockerfile = path
		c.EventName, c.PRNumber, c.RunID = "pull_request", "7", "42"
		if modify != nil {
			modify(c)
		}
	})}, options...)...)
}

func TestPrescanClean(t *testing.T) {
	h := prescanHarness(t, nil)
	assert.Equal(t, 0, h.g.Prescan(t.Context()))
	assert.Equal(t, 1, h.scout.Count(runtimeBase), "the runtime base is scanned from the registry")
	assert.Equal(t, 1, h.scout.Count(builderBase), "and the builder image")
	assert.Equal(t, "true", h.out()["scanned"])
	assert.Equal(t, "false", h.out()["findings"])
	assert.Equal(t, "alpine:3.24\ngolang:1.26", h.out()["bases"])
	assert.Empty(t, h.gh.Logged("comment create"), "a clean prescan does not comment")
	assert.Empty(t, h.gh.Logged("comment update"))
	assert.Contains(t, h.readSummary(), "## Pre-build scan: Base image `alpine:3.24`\n")
}

func TestPrescanRuntimeFindingsFail(t *testing.T) {
	h := prescanHarness(t, nil)
	h.scout.Image(runtimeBase).RC, h.scout.Image(runtimeBase).SARIF = testutil.Code(2), tableSARIF(t)
	assert.Equal(t, 2, h.g.Prescan(t.Context()))
	assert.Equal(t, "true", h.out()["findings"])

	comment := h.gh.Logged("comment create")[0]
	marker := "<!-- image-scan-prescan:" + h.g.Config.Prescan.Dockerfile + " -->"
	assert.True(t, strings.HasPrefix(comment, "o/r#7 "+marker+"\n#### ❌ Pre-build scan `"), comment)
	assert.Contains(t, comment, "` (2 critical, 2 high, 1 unknown)\n\n**Base image `alpine:3.24`**, fails the build\n\n| CVE |")
	assert.True(t, strings.HasSuffix(comment, "<sub>Clean: `golang:1.26` · [Full report](https://github.com/o/r/actions/runs/42)</sub>"), comment)
}

func TestPrescanBuilderFindingsFail(t *testing.T) {
	h := prescanHarness(t, nil)
	h.scout.Image(builderBase).RC, h.scout.Image(builderBase).SARIF = testutil.Code(2), tableSARIF(t)
	assert.Equal(t, 2, h.g.Prescan(t.Context()), "build time only images must be free of CVEs too")
	comment := h.gh.Logged("comment create")[0]
	assert.Contains(t, comment, "#### ❌ Pre-build scan `")
	assert.Contains(t, comment, "**Builder image `golang:1.26` (stage `build`)**, fails the build\n")
}

func TestPrescanAdvisory(t *testing.T) {
	h := prescanHarness(t, func(c *gate.Config) { c.Enforce = "false" })
	h.scout.Image(runtimeBase).RC, h.scout.Image(runtimeBase).SARIF = testutil.Code(2), tableSARIF(t)
	h.scout.Image(builderBase).RC, h.scout.Image(builderBase).SARIF = testutil.Code(2), tableSARIF(t)
	assert.Equal(t, 0, h.g.Prescan(t.Context()), "enforce: false is advisory for every image")
	assert.Equal(t, "true", h.out()["findings"])
	comment := h.gh.Logged("comment create")[0]
	assert.Contains(t, comment, "#### ⚠️ Pre-build scan `")
	assert.Contains(t, comment, ", advisory)\n")
	assert.Contains(t, comment, "**Base image `alpine:3.24`**, advisory\n")
}

func TestPrescanSource(t *testing.T) {
	source := t.TempDir()
	h := prescanHarness(t, func(c *gate.Config) { c.Prescan.Source = source })
	ref := "fs://" + source
	h.scout.Image(ref).RC, h.scout.Image(ref).SARIF = testutil.Code(2), tableSARIF(t)
	assert.Equal(t, 0, h.g.Prescan(t.Context()), "the source is advisory")
	assert.Positive(t, h.scout.Count(ref), "its lockfiles are scanned from the directory")
	assert.Contains(t, h.gh.Logged("comment create")[0], "**Source `"+source+"`**, advisory")

	h = prescanHarness(t, func(c *gate.Config) { c.Prescan.Source, c.Prescan.EnforceSource = source, "true" })
	h.scout.Image(ref).RC, h.scout.Image(ref).SARIF = testutil.Code(2), tableSARIF(t)
	assert.Equal(t, 2, h.g.Prescan(t.Context()), "unless enforce-source")
}

func TestPrescanInfraFailure(t *testing.T) {
	source := t.TempDir()
	h := prescanHarness(t, func(c *gate.Config) { c.Prescan.Source = source })
	h.scout.Image("fs://" + source).RC = testutil.Code(1)
	assert.Equal(t, 0, h.g.Prescan(t.Context()), "an advisory scan that cannot run only warns")
	assert.True(t, h.logHas("::warning::Cannot scan "+source+" (advisory), skipped"))

	h = prescanHarness(t, nil)
	h.scout.Image(builderBase).RC = testutil.Code(1)
	assert.Equal(t, 10, h.g.Prescan(t.Context()), "an enforced one fails like the gate")
}

func TestPrescanFixedKeepsThePreviousReport(t *testing.T) {
	h := prescanHarness(t, nil)
	marker := "<!-- image-scan-prescan:" + h.g.Config.Prescan.Dockerfile + " -->"
	h.gh.Comments = []github.Comment{{ID: 9, Body: marker + "\n#### ❌ Pre-build scan `Dockerfile` (1 high)\n\n| CVE |\n"}}
	assert.Equal(t, 0, h.g.Prescan(t.Context()))
	update := h.gh.Logged("comment update")[0]
	assert.Contains(t, update, "(fixed, no critical/high vulnerabilities left)\n\n<sub>Clean: `alpine:3.24`, `golang:1.26`")
	assert.Contains(t, update, "<summary>Previous report</summary>\n\n#### ❌ Pre-build scan `Dockerfile` (1 high)")
}

func TestPrescanScope(t *testing.T) {
	h := prescanHarness(t, func(c *gate.Config) { c.ScanPaths = "^web/" })
	h.g.ChangedFiles = func(context.Context) ([]string, error) { return []string{"api/main.go"}, nil }
	assert.Equal(t, 0, h.g.Prescan(t.Context()))
	assert.Empty(t, h.scout.Lines(), "scan-paths skips it")
	assert.Equal(t, "false", h.out()["scanned"])
	assert.Equal(t, "alpine:3.24\ngolang:1.26", h.out()["bases"], "the bases are listed anyway")
}

func TestPrescanMisconfiguration(t *testing.T) {
	h := prescanHarness(t, func(c *gate.Config) { c.Prescan.Dockerfile = "missing/Dockerfile" })
	assert.Equal(t, 1, h.g.Prescan(t.Context()))
	assert.True(t, h.logHas("::error::dockerfile 'missing/Dockerfile' does not exist (is the repository checked out?)"))

	h = prescanHarness(t, func(c *gate.Config) { c.Prescan.Target = "nope" })
	assert.Equal(t, 1, h.g.Prescan(t.Context()))

	h = prescanHarness(t, func(c *gate.Config) { c.Prescan.EnforceSource = "maybe" })
	assert.Equal(t, 1, h.g.Prescan(t.Context()))
	assert.True(t, h.logHas("::error::enforce-source must be true or false, got 'maybe'"))
}

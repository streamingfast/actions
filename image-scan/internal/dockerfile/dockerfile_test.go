package dockerfile_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/streamingfast/actions/image-scan/internal/dockerfile"
)

const multiStage = `# syntax=docker/dockerfile:1
ARG GO_VERSION=1.26
ARG ALPINE=3.24

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
ARG ALPINE=ignored
RUN --mount=type=cache,target=/root/.cache \
    go build -o /app ./cmd/app

FROM node:24 AS web
RUN echo --from=not-a-flag

FROM web AS assets
COPY --from=ghcr.io/org/tools:1.0 /bin/tool /bin/tool

FROM alpine:${ALPINE} AS runtime
RUN apk add --no-cache ca-certificates

FROM runtime
COPY --from=build /app /app
COPY --from=assets /dist /dist
`

func TestBases(t *testing.T) {
	bases, warnings, err := dockerfile.Bases(multiStage, nil, "")
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.Equal(t, []dockerfile.Base{
		{Image: "alpine:3.24", Stage: "runtime", Runtime: true},
		{Image: "golang:1.26-alpine", Stage: "build"},
		{Image: "node:24", Stage: "web"},
		{Image: "ghcr.io/org/tools:1.0", Stage: "assets"},
	}, bases, "the runtime base follows FROM <stage>, the builders are every stage the target reaches")
}

func TestBasesBuildArgsOverrideTheDefaults(t *testing.T) {
	bases, _, err := dockerfile.Bases(multiStage, map[string]string{"ALPINE": "3.23"}, "")
	require.NoError(t, err)
	assert.Equal(t, "alpine:3.23", bases[0].Image)
}

func TestBasesTarget(t *testing.T) {
	bases, _, err := dockerfile.Bases(multiStage, nil, "web")
	require.NoError(t, err)
	assert.Equal(t, []dockerfile.Base{{Image: "node:24", Stage: "web", Runtime: true}}, bases, "only the stages the target reaches")

	_, _, err = dockerfile.Bases(multiStage, nil, "missing")
	assert.ErrorContains(t, err, `target stage "missing" not found`)
}

func TestBasesSkipsScratchAndUnresolved(t *testing.T) {
	content := "ARG BASE\nFROM ${BASE} AS build\nRUN true\nFROM scratch\nCOPY --from=build /a /a\nCOPY --from=0 /b /b\n"
	bases, warnings, err := dockerfile.Bases(content, nil, "")
	require.NoError(t, err)
	assert.Empty(t, bases)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "line 2: cannot resolve the image \"${BASE}\" of stage build")
}

func TestBasesStageByIndexAndMount(t *testing.T) {
	content := "FROM debian:12\nFROM ubuntu:24.04\nRUN --mount=type=bind,from=0,target=/x --mount=from=\"busybox:1\",target=/y true\nFROM 1\n"
	bases, _, err := dockerfile.Bases(content, nil, "")
	require.NoError(t, err)
	assert.Equal(t, []dockerfile.Base{
		{Image: "ubuntu:24.04", Stage: "1", Runtime: true},
		{Image: "debian:12", Stage: "0"},
		{Image: "busybox:1", Stage: "1"},
	}, bases)
}

func TestBasesExpansion(t *testing.T) {
	content := "ARG REG\nARG TAG=1\nFROM ${REG:-docker.io}/library/alpine:$TAG${SUFFIX:+-x}\n"
	bases, _, err := dockerfile.Bases(content, nil, "")
	require.NoError(t, err)
	assert.Equal(t, "docker.io/library/alpine:1", bases[0].Image)
}

func TestBasesNeedsAFrom(t *testing.T) {
	_, _, err := dockerfile.Bases("# nothing\n", nil, "")
	assert.ErrorContains(t, err, "no FROM instruction")
}

func TestParseBuildArgs(t *testing.T) {
	args, err := dockerfile.ParseBuildArgs("A=1\n B = two \n\nC=x=y\n")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"A": "1", "B": "two", "C": "x=y"}, args)

	_, err = dockerfile.ParseBuildArgs("nope")
	assert.ErrorContains(t, err, `"nope" is not NAME=value`)
}

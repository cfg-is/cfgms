// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// apkPackageStep matches an `apk` invocation that downloads packages: `apk add`
// or `apk upgrade`, with any options before the subcommand
// (`apk --no-cache add|upgrade ...`, `apk -X <url> add ...`). The match stays
// inside one shell command: it does not cross `;`, `&` or `|`.
var apkPackageStep = regexp.MustCompile(`\bapk\b[^;&|]*?\b(?:add|upgrade)\b`)

// apkRetryLoop matches the retry form an apk step must use, on a RUN instruction
// whose whitespace is collapsed: five tries, the apk command(s) followed by
// `&& break`, a non-zero exit after the fifth failure, and a wait between tries.
// The loop body holds no `;`, so it is exactly the apk command chain.
var apkRetryLoop = regexp.MustCompile(
	`for i in 1 2 3 4 5; do ([^;]+) && break; if \[ "\$i" = 5 \]; then exit 1; fi;(?: [^;]*;)? sleep [1-9][0-9]*; done`)

// dockerfileRunInstructions returns the logical RUN instructions of a
// Dockerfile, with `\`-continued lines joined and whitespace collapsed. Comment
// lines (a `#` after leading whitespace) are dropped, including inside a
// continued instruction, as Docker itself does.
func dockerfileRunInstructions(dockerfile string) []string {
	var instructions []string
	var current []string
	flush := func() {
		if len(current) == 0 {
			return
		}
		fields := strings.Fields(strings.Join(current, " "))
		current = nil
		if len(fields) > 0 && strings.EqualFold(fields[0], "RUN") {
			instructions = append(instructions, strings.Join(fields, " "))
		}
	}
	for _, line := range strings.Split(dockerfile, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasSuffix(trimmed, `\`) {
			current = append(current, strings.TrimSuffix(trimmed, `\`))
			continue
		}
		current = append(current, trimmed)
		flush()
	}
	flush()
	return instructions
}

// apkSteps returns the RUN instructions that run `apk add` or `apk upgrade`.
func apkSteps(dockerfile string) []string {
	var steps []string
	for _, instruction := range dockerfileRunInstructions(dockerfile) {
		if apkPackageStep.MatchString(instruction) {
			steps = append(steps, instruction)
		}
	}
	return steps
}

// bareApkSteps returns the apk steps that lack the retry form, i.e. that would
// fail the image build on one transient error from the package mirror. A step is
// bare when an apk call is left after every well-formed retry loop is removed,
// so a retry loop elsewhere in the same instruction does not cover a bare call.
func bareApkSteps(dockerfile string) []string {
	var bare []string
	for _, step := range apkSteps(dockerfile) {
		if apkPackageStep.MatchString(apkRetryLoop.ReplaceAllString(step, "")) {
			bare = append(bare, step)
		}
	}
	return bare
}

// TestImageBuildApkStepsRetry locks in that every Alpine package step in the
// controller and steward image builds retries after a network failure (Issue
// #6850). A single-try `apk add` against the public Alpine mirror failed a
// merge group's Fleet E2E image build on one TLS error before any test ran.
// The minimum step count keeps the check from passing on a file it failed to
// parse.
func TestImageBuildApkStepsRetry(t *testing.T) {
	for _, tc := range []struct {
		path         string
		minimumSteps int
	}{
		{path: "cmd/controller/Dockerfile", minimumSteps: 2},
		{path: "cmd/steward/Dockerfile", minimumSteps: 2},
		{path: "cmd/steward/Dockerfile.debian", minimumSteps: 1},
	} {
		t.Run(tc.path, func(t *testing.T) {
			dockerfile := readDeploymentFile(t, tc.path)

			assert.GreaterOrEqual(t, len(apkSteps(dockerfile)), tc.minimumSteps,
				"expected at least %d apk steps; the parser may have missed them", tc.minimumSteps)
			assert.Empty(t, bareApkSteps(dockerfile),
				"every apk add/upgrade step must run inside the retry loop: "+
					`for i in 1 2 3 4 5; do <apk ...> && break; if [ "$i" = 5 ]; then exit 1; fi; ...; sleep 5; done`)
		})
	}
}

func TestBareApkStepsHelper(t *testing.T) {
	const retryLoop = `RUN for i in 1 2 3 4 5; do \
      apk add --no-cache git ca-certificates && break; \
      if [ "$i" = 5 ]; then exit 1; fi; \
      echo "apk add failed (try $i of 5), retrying in 5s" >&2; sleep 5; \
    done
`
	for _, tc := range []struct {
		name       string
		dockerfile string
		wantSteps  int
		wantBare   []string
	}{
		{
			name:       "single-try builder apk add is bare",
			dockerfile: "FROM alpine AS builder\nRUN apk add --no-cache git ca-certificates\n",
			wantSteps:  1,
			wantBare:   []string{"RUN apk add --no-cache git ca-certificates"},
		},
		{
			name:       "single-try runtime upgrade and add chain is bare",
			dockerfile: "FROM alpine\nRUN apk --no-cache upgrade && apk add --no-cache ca-certificates wget\n",
			wantSteps:  1,
			wantBare:   []string{"RUN apk --no-cache upgrade && apk add --no-cache ca-certificates wget"},
		},
		{
			name:       "option before add subcommand is an apk step",
			dockerfile: "FROM alpine\nRUN apk --no-cache add ca-certificates netcat-openbsd\n",
			wantSteps:  1,
			wantBare:   []string{"RUN apk --no-cache add ca-certificates netcat-openbsd"},
		},
		{
			name:       "continued retry loop is not bare",
			dockerfile: "FROM alpine AS builder\n# Retry: one transient error must not fail the build.\n" + retryLoop,
			wantSteps:  1,
		},
		{
			name: "retry loop with the runtime chain is not bare",
			dockerfile: `FROM alpine
RUN for i in 1 2 3 4 5; do \
      apk --no-cache upgrade && apk add --no-cache ca-certificates wget && break; \
      if [ "$i" = 5 ]; then exit 1; fi; \
      echo "apk failed (try $i of 5), retrying in 5s" >&2; sleep 5; \
    done
`,
			wantSteps: 1,
		},
		{
			name: "loop that never fails the build is bare",
			dockerfile: `FROM alpine
RUN for i in 1 2 3 4 5; do \
      apk add --no-cache git && break; \
      sleep 5; \
    done
`,
			wantSteps: 1,
			wantBare: []string{
				`RUN for i in 1 2 3 4 5; do apk add --no-cache git && break; sleep 5; done`,
			},
		},
		{
			name: "retry loop beside a bare apk call does not cover it",
			dockerfile: `FROM alpine
RUN apk add --no-cache git && for i in 1 2 3 4 5; do \
      apk add --no-cache ca-certificates && break; \
      if [ "$i" = 5 ]; then exit 1; fi; \
      sleep 5; \
    done
`,
			wantSteps: 1,
			wantBare: []string{
				`RUN apk add --no-cache git && for i in 1 2 3 4 5; do apk add --no-cache ca-certificates && break; if [ "$i" = 5 ]; then exit 1; fi; sleep 5; done`,
			},
		},
		{
			name: "exit on the first failure is not the retry form",
			dockerfile: `FROM alpine
RUN for i in 1 2 3 4 5; do \
      apk add --no-cache git && break; \
      exit 1; \
      sleep 5; \
    done
`,
			wantSteps: 1,
			wantBare: []string{
				`RUN for i in 1 2 3 4 5; do apk add --no-cache git && break; exit 1; sleep 5; done`,
			},
		},
		{
			name:       "option with a value before add is an apk step",
			dockerfile: "FROM alpine\nRUN apk -X https://mirror.example/main add git\n",
			wantSteps:  1,
			wantBare:   []string{"RUN apk -X https://mirror.example/main add git"},
		},
		{
			name:       "exec form apk add is an apk step",
			dockerfile: "FROM alpine\nRUN [\"apk\", \"add\", \"git\"]\n",
			wantSteps:  1,
			wantBare:   []string{`RUN ["apk", "add", "git"]`},
		},
		{
			name:       "comment line mentioning apk add is ignored",
			dockerfile: "FROM alpine\n# the apk add on the next line\n    # apk --no-cache upgrade\n" + retryLoop,
			wantSteps:  1,
		},
		{
			name:       "only a comment mentions apk add",
			dockerfile: "FROM alpine\n# the apk add on the next line\nRUN echo ok\n",
			wantSteps:  0,
		},
		{
			name:       "apk without add or upgrade is not a package step",
			dockerfile: "FROM alpine\nRUN apk info\nRUN echo apkadd\n",
			wantSteps:  0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Len(t, apkSteps(tc.dockerfile), tc.wantSteps)
			assert.Equal(t, tc.wantBare, bareApkSteps(tc.dockerfile))
		})
	}
}

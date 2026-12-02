// Package dockerfile lists the external images a Dockerfile builds from, without building it: the base of the final stage
// (what the image ships) and the images of the stages it only builds with.
//
// It reads what the scan needs and nothing more: global ARGs (with the build arguments), FROM, and the --from= of COPY and
// RUN --mount. Only the stages the target reaches count, like BuildKit builds them.
package dockerfile

import (
	"fmt"
	"iter"
	"os"
	"strconv"
	"strings"
)

// Base is an external image of the Dockerfile. Runtime is the base of the target stage (following FROM <stage>), its packages
// are in the image, the others (builder stages, COPY --from=<image>) are build time only.
type Base struct {
	Image   string
	Stage   string // the stage using it, its name or its index
	Runtime bool
}

type stage struct {
	name  string
	from  string   // the image or stage of FROM, variables expanded
	froms []string // --from= of COPY and RUN --mount, variables expanded
	line  int
}

// Bases lists the external images of the Dockerfile that target (empty: the last stage) builds from, runtime first, each image
// once. An image with a variable that has no value (no default, no build argument) is skipped with a warning, scratch always is.
func Bases(content string, buildArgs map[string]string, target string) (bases []Base, warnings []string, err error) {
	stages, err := parse(content, buildArgs)
	if err != nil {
		return nil, nil, err
	}
	if len(stages) == 0 {
		return nil, nil, fmt.Errorf("no FROM instruction")
	}

	byName := map[string]int{}
	for i, s := range stages {
		if s.name != "" {
			byName[strings.ToLower(s.name)] = i
		}
	}
	stageOf := func(ref string, before int) (int, bool) {
		if i, ok := byName[strings.ToLower(ref)]; ok && i < before {
			return i, true
		}
		if n, err := strconv.Atoi(ref); err == nil && n >= 0 && n < before {
			return n, true
		}
		return 0, false
	}

	last := len(stages) - 1
	if target != "" {
		i, ok := byName[strings.ToLower(target)]
		if !ok {
			return nil, nil, fmt.Errorf("target stage %q not found", target)
		}
		last = i
	}

	seen := map[string]bool{}
	add := func(image string, s int, runtime bool) {
		if strings.EqualFold(image, "scratch") || seen[image] {
			return
		}
		if strings.Contains(image, "$") || image == "" {
			warnings = append(warnings, fmt.Sprintf("line %d: cannot resolve the image %q of stage %s, pass its value in build-args", stages[s].line, image, stages[s].label(s)))
			return
		}
		seen[image] = true
		bases = append(bases, Base{Image: image, Stage: stages[s].label(s), Runtime: runtime})
	}

	// The runtime chain: the target, then the stage of its FROM, until an image
	runtime := map[int]bool{}
	for i := last; ; {
		runtime[i] = true
		parent, ok := stageOf(stages[i].from, i)
		if !ok {
			add(stages[i].from, i, true)
			break
		}
		i = parent
	}

	// Every stage the target reaches, by FROM or --from=
	reached := map[int]bool{}
	queue := []int{last}
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		if reached[i] {
			continue
		}
		reached[i] = true
		for _, ref := range append([]string{stages[i].from}, stages[i].froms...) {
			if parent, ok := stageOf(ref, i); ok {
				queue = append(queue, parent)
			}
		}
	}
	for i, s := range stages {
		if !reached[i] {
			continue
		}
		if _, ok := stageOf(s.from, i); !ok && !runtime[i] {
			add(s.from, i, false)
		}
		for _, ref := range s.froms {
			if _, ok := stageOf(ref, i); !ok {
				add(ref, i, false)
			}
		}
	}
	return bases, warnings, nil
}

func (s stage) label(i int) string {
	if s.name != "" {
		return s.name
	}
	return strconv.Itoa(i)
}

// parse reads the stages, expanding the global ARGs (overridden by the build arguments) in FROM and --from=.
func parse(content string, buildArgs map[string]string) ([]stage, error) {
	args := map[string]string{}
	var stages []stage

	for line, at := range instructions(content) {
		instruction, rest, _ := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)

		switch strings.ToUpper(instruction) {
		case "ARG":
			// Only the global ARGs (before the first FROM) apply to FROM
			if len(stages) > 0 {
				continue
			}
			for field := range strings.FieldsSeq(rest) {
				name, value, hasDefault := strings.Cut(field, "=")
				if v, ok := buildArgs[name]; ok {
					args[name] = v
				} else if hasDefault {
					args[name] = unquote(expand(value, args))
				}
			}
		case "FROM":
			var fields []string
			for f := range strings.FieldsSeq(rest) {
				if !strings.HasPrefix(f, "--") {
					fields = append(fields, f)
				}
			}
			if len(fields) == 0 {
				return nil, fmt.Errorf("line %d: FROM without an image", at)
			}
			s := stage{from: expand(fields[0], args), line: at}
			if len(fields) >= 3 && strings.EqualFold(fields[1], "AS") {
				s.name = fields[2]
			}
			stages = append(stages, s)
		case "COPY", "ADD", "RUN":
			if len(stages) == 0 {
				continue
			}
			for ref := range fromFlags(rest) {
				stages[len(stages)-1].froms = append(stages[len(stages)-1].froms, expand(ref, args))
			}
		}
	}
	return stages, nil
}

// fromFlags yields the stages or images of the leading flags of COPY, ADD and RUN: --from=<ref> and --mount=...,from=<ref>.
// The flags end at the first argument, a from= of the command itself is not one.
func fromFlags(rest string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for field := range strings.FieldsSeq(rest) {
			flag, ok := strings.CutPrefix(field, "--")
			if !ok {
				return
			}
			if ref, ok := strings.CutPrefix(flag, "from="); ok {
				if !yield(unquote(ref)) {
					return
				}
			}
			if mount, ok := strings.CutPrefix(flag, "mount="); ok {
				for option := range strings.SplitSeq(mount, ",") {
					if ref, ok := strings.CutPrefix(option, "from="); ok && !yield(unquote(ref)) {
						return
					}
				}
			}
		}
	}
}

// instructions yields the instructions with their line number: continuations joined, comments and empty lines skipped.
func instructions(content string) iter.Seq2[string, int] {
	return func(yield func(string, int) bool) {
		var b strings.Builder
		start := 0
		for i, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if b.Len() == 0 {
				start = i + 1
			}
			// a comment inside a continuation is dropped, like the Docker parser does
			if line == "" && b.Len() == 0 || strings.HasPrefix(line, "#") {
				continue
			}
			if joined, ok := strings.CutSuffix(line, "\\"); ok {
				b.WriteString(joined + " ")
				continue
			}
			b.WriteString(line)
			if !yield(strings.TrimSpace(b.String()), start) {
				return
			}
			b.Reset()
		}
		if b.Len() > 0 {
			yield(strings.TrimSpace(b.String()), start)
		}
	}
}

// expand replaces $NAME, ${NAME}, ${NAME:-default} and ${NAME:+value}, an unknown variable is left as is.
func expand(s string, args map[string]string) string {
	return os.Expand(s, func(name string) string {
		if n, def, ok := strings.Cut(name, ":-"); ok {
			if v := args[n]; v != "" {
				return v
			}
			return expand(def, args)
		}
		if n, alt, ok := strings.Cut(name, ":+"); ok {
			if args[n] != "" {
				return expand(alt, args)
			}
			return ""
		}
		if v, ok := args[name]; ok {
			return v
		}
		return "${" + name + "}"
	})
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// ParseBuildArgs reads NAME=value pairs, one per line, like the build-args of docker/build-push-action.
func ParseBuildArgs(s string) (map[string]string, error) {
	args := map[string]string{}
	for field := range strings.Lines(s) {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		name, value, ok := strings.Cut(field, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("build-args: %q is not NAME=value", field)
		}
		args[strings.TrimSpace(name)] = strings.TrimSpace(value)
	}
	return args, nil
}

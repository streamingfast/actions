package gate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/streamingfast/actions/image-scan/internal/dockerfile"
	"github.com/streamingfast/actions/image-scan/internal/report"
	"github.com/streamingfast/actions/image-scan/internal/scanner"
	"github.com/streamingfast/actions/image-scan/internal/scout"
)

// PrescanConfig is the inputs of the prescan action, next to the shared ones of Config (severities, VEX, scan-paths, enforce
// for the runtime base).
type PrescanConfig struct {
	Dockerfile    string // path of the Dockerfile, Dockerfile by default
	Target        string // stage of the image, the last one when empty
	BuildArgs     string // NAME=value lines, the values of the ARGs of FROM
	Source        string // directory whose lockfiles are scanned, empty scans none
	EnforceSource string // findings of the source fail, false by default
}

// prescanTarget is one scan of the prescan.
type prescanTarget struct {
	kind    string // "Base image", "Builder image" or "Source"
	name    string // the image or the directory, as written
	stage   string
	ref     string // what the scanner reads
	enforce bool
}

func (t prescanTarget) label() string {
	label := fmt.Sprintf("%s `%s`", t.kind, t.name)
	if t.stage != "" && t.kind == "Builder image" {
		label += fmt.Sprintf(" (stage `%s`)", t.stage)
	}
	return label
}

type prescanResult struct {
	target prescanTarget
	ScanResult
}

// Prescan scans, before the image is built, the external images of its Dockerfile and optionally the lockfiles of its
// source: every image (the runtime base and the builder images, even build time only images must be free of CVEs) fails the
// build like the gate (following enforce), the source is advisory unless enforce-source. It returns the exit code: 0 clean (or advisory), 2 enforced findings, 10 an
// enforced scan could not run, 1 anything else.
func (g *Gate) Prescan(ctx context.Context) int {
	var (
		scanned, findings bool
		bases             []string
	)
	run, err := g.scope(ctx)
	if err != nil {
		g.Log.Errorf("%v", err)
		return 1
	}
	defer func() {
		set := func(name, value string) {
			if err := g.Files.SetOutput(name, value); err != nil {
				g.Log.Warningf("Cannot write the %s output: %v", name, err)
			}
		}
		set("scanned", fmt.Sprint(scanned))
		set("findings", fmt.Sprint(findings))
		set("bases", strings.Join(bases, "\n"))
	}()

	targets, err := g.prescanTargets()
	if err != nil {
		g.Log.Errorf("%v", err)
		return 1
	}
	for _, t := range targets {
		if t.kind != "Source" {
			bases = append(bases, t.name)
		}
	}
	if !run {
		return 0
	}
	scanned = true

	var results []prescanResult
	code := 0
	for _, t := range targets {
		result, err := g.scanTarget(ctx, t.ref, t.enforce)
		if err != nil {
			g.Log.Errorf("%v", err)
			return 1
		}
		results = append(results, prescanResult{t, result})
		switch {
		case !result.Ran() && t.enforce:
			if code == 0 {
				code = scanner.ExitInfra
			}
		case !result.Ran():
			g.Log.Warningf("Cannot scan %s (advisory), skipped", t.name)
		case result.Findings:
			findings = true
			if t.enforce {
				code = scanner.ExitFindings
			}
		}
		if result.Ran() && result.Report != "" {
			if err := g.Files.AppendSummary(fmt.Sprintf("## Pre-build scan: %s\n\n%s", t.label(), result.Report)); err != nil {
				g.Log.Warningf("Cannot write the job summary: %v", err)
			}
		}
	}

	if comment, ok := g.prescanComment(results, code == scanner.ExitFindings, false); ok {
		fixed, _ := g.prescanComment(results, false, true)
		result := ScanResult{Code: scanner.ExitClean, Findings: findings, Comment: comment}
		if !findings {
			result.FixedComment = fixed
		}
		marker := fmt.Sprintf("<!-- image-scan-prescan:%s -->", htmlSafe(g.dockerfilePath()))
		if err := g.comment(ctx, marker, result); err != nil {
			g.Log.Warningf("Cannot publish the prescan report: %v", err)
		}
	}
	return code
}

func (g *Gate) dockerfilePath() string { return cmpOr(g.Config.Prescan.Dockerfile, "Dockerfile") }

// prescanTargets reads the Dockerfile into the scans to run: the runtime base, the builder images, then the source.
func (g *Gate) prescanTargets() ([]prescanTarget, error) {
	cfg := g.Config.Prescan
	enforce, err := parseBool("enforce", g.Config.Enforce, true)
	if err != nil {
		return nil, err
	}
	enforceSource, err := parseBool("enforce-source", cfg.EnforceSource, false)
	if err != nil {
		return nil, err
	}
	buildArgs, err := dockerfile.ParseBuildArgs(cfg.BuildArgs)
	if err != nil {
		return nil, err
	}

	path := g.dockerfilePath()
	content, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("dockerfile '%s' does not exist (is the repository checked out?)", path)
		}
		return nil, fmt.Errorf("cannot read the dockerfile '%s': %w", path, err)
	}
	bases, warnings, err := dockerfile.Bases(string(content), buildArgs, cfg.Target)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, w := range warnings {
		g.Log.Warningf("%s: %s", path, w)
	}

	var targets []prescanTarget
	for _, b := range bases {
		t := prescanTarget{kind: "Builder image", name: b.Image, stage: b.Stage, ref: "registry://" + b.Image, enforce: enforce}
		if b.Runtime {
			t.kind = "Base image"
		}
		targets = append(targets, t)
	}
	if cfg.Source != "" {
		abs, err := filepath.Abs(cfg.Source)
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(abs); err != nil {
			return nil, fmt.Errorf("source '%s' does not exist", cfg.Source)
		}
		targets = append(targets, prescanTarget{kind: "Source", name: cfg.Source, ref: "fs://" + abs, enforce: enforceSource})
	}
	return targets, nil
}

// prescanComment is the pull request comment: one title for the Dockerfile, a CVE table per target with findings, the clean
// ones in the footer. ok is false when no scan ran.
func (g *Gate) prescanComment(results []prescanResult, failing, fixed bool) (string, bool) {
	var (
		b                strings.Builder
		active           []scout.Finding
		anyFindings, ran bool
		clean, failed    []string
	)
	for _, r := range results {
		switch {
		case !r.Ran():
			failed = append(failed, "`"+r.target.name+"`")
		case r.Findings:
			anyFindings = true
			active = append(active, r.Active...)
		default:
			clean = append(clean, "`"+r.target.name+"`")
		}
		ran = ran || r.Ran()
	}
	if !ran {
		return "", false
	}

	severities := g.severityList()
	var title string
	switch {
	case anyFindings && failing:
		title = commentTitleOf("❌", "Pre-build scan", g.dockerfilePath(), cmpOr(report.SeverityCounts(active), "vulnerabilities found"))
	case anyFindings:
		title = commentTitleOf("⚠️", "Pre-build scan", g.dockerfilePath(), cmpOr(report.SeverityCounts(active), "vulnerabilities found")+", advisory")
	case fixed:
		title = commentTitleOf("✅", "Pre-build scan", g.dockerfilePath(), fmt.Sprintf("fixed, no %s vulnerabilities left", severities))
	default:
		title = commentTitleOf("✅", "Pre-build scan", g.dockerfilePath(), fmt.Sprintf("no %s vulnerabilities", severities))
	}
	b.WriteString(title + "\n\n")

	for _, r := range results {
		if !r.Ran() || !r.Findings {
			continue
		}
		verdict := "advisory"
		if r.target.enforce {
			verdict = "fails the build"
		}
		fmt.Fprintf(&b, "**%s**, %s\n\n", r.target.label(), verdict)
		if len(r.Active) > 0 {
			fmt.Fprintf(&b, "%s\n\n", report.FindingsMarkdown(r.Active, report.DefaultLimit))
		}
	}

	var footer []string
	if len(clean) > 0 {
		footer = append(footer, "Clean: "+strings.Join(clean, ", "))
	}
	if len(failed) > 0 {
		footer = append(footer, "Not scanned (scanner failure): "+strings.Join(failed, ", "))
	}
	if url := g.runURL(); url != "" {
		footer = append(footer, fmt.Sprintf("[Full report](%s)", url))
	}
	if len(footer) > 0 {
		b.WriteString("<sub>" + strings.Join(footer, " · ") + "</sub>\n")
	}
	return b.String(), true
}

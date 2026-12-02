package gate

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// maxCommentBytes keeps the comment below the 65536 characters GitHub accepts.
const maxCommentBytes = 60000

// publish writes the scan report to the job summary and, on a pull_request, to a comment created or updated in place.
// A clean scan is quiet: no comment is created, and the existing one (an earlier failing run) is updated.
func (g *Gate) publish(ctx context.Context, image string, result ScanResult) error {
	// No report when the scanner could not run (infra failure)
	if !result.Ran() || result.Report == "" {
		return nil
	}
	if err := g.Files.AppendSummary(fmt.Sprintf("## Image scan (%s)\n\n%s", image, result.Report)); err != nil {
		return err
	}
	// The image is in the marker so a matrix (one image per architecture) does not overwrite itself
	return g.comment(ctx, fmt.Sprintf("<!-- image-scan:%s -->", htmlSafe(image)), result)
}

// comment creates or updates in place, on a pull_request, the comment starting with marker, from result.Comment (and
// result.FixedComment). A clean result is only posted over an existing comment.
func (g *Gate) comment(ctx context.Context, marker string, result ScanResult) error {
	if g.Config.EventName != "pull_request" {
		return nil
	}

	number, err := strconv.Atoi(g.Config.PRNumber)
	if err != nil {
		return fmt.Errorf("the pull request number is missing")
	}
	comments, err := g.GitHub.ListComments(ctx, g.Config.Repo, number)
	if err != nil {
		return err
	}
	var existing int64
	for _, c := range comments {
		if strings.HasPrefix(c.Body, marker) {
			existing = c.ID
			break
		}
	}

	// Nothing to tell on a clean scan, unless an earlier run of the pull request reported a problem that is now gone
	if !result.Findings && existing == 0 {
		return nil
	}

	content := result.Comment
	if !result.Findings && result.FixedComment != "" {
		// The findings of an earlier run are gone: say so, and keep that report below, collapsed
		existingBody := ""
		for _, c := range comments {
			if c.ID == existing {
				existingBody = c.Body
			}
		}
		if previous := previousReport(strings.TrimPrefix(existingBody, marker)); previous != "" {
			content = strings.TrimRight(result.FixedComment, "\n") + "\n\n" + previous
		}
	}
	if len(content) > maxCommentBytes {
		content = content[:maxCommentBytes]
	}
	// a multibyte character cut in half is dropped
	content = strings.ToValidUTF8(content, "")
	body := fmt.Sprintf("%s\n%s", marker, content)
	body = strings.TrimRight(body, "\n")
	// A cut report must not leave its collapsed block open
	if strings.Count(body, "<details>") > strings.Count(body, "</details>") {
		body += "\n\n</details>"
	}

	if existing != 0 {
		return g.GitHub.UpdateComment(ctx, g.Config.Repo, existing, body)
	}
	return g.GitHub.CreateComment(ctx, g.Config.Repo, number, body)
}

// commentTitle is the heading of the pull request comment: the image without its digest (which the footer names), so the
// comments of the images of one pull request are told apart at a glance.
func commentTitle(icon, image, status string) string {
	name, _, _ := strings.Cut(image, "@")
	return commentTitleOf(icon, "Image scan", name, status)
}

func commentTitleOf(icon, what, name, status string) string {
	return fmt.Sprintf("#### %s %s `%s` (%s)", icon, what, name, status)
}

// runURL is the page of the run, whose job summary holds the full report, empty outside of a run.
func (g *Gate) runURL() string {
	if g.Config.Repo == "" || g.Config.RunID == "" {
		return ""
	}
	return fmt.Sprintf("%s/%s/actions/runs/%s", cmpOr(g.Config.ServerURL, "https://github.com"), g.Config.Repo, g.Config.RunID)
}

// severityList is the severities that fail, like critical/high.
func (g *Gate) severityList() string {
	return strings.ReplaceAll(strings.ToLower(strings.ReplaceAll(cmpOr(g.Config.Severities, "critical,high"), " ", "")), ",", "/")
}

// commentFooter names the scanned digest, short, and links the run, whose job summary holds the full report.
func (g *Gate) commentFooter(image, scoutReport string) string {
	ref := image
	name, digest, found := strings.Cut(image, "@")
	if !found {
		digest = sha256Digest.FindString(scoutReport)
	}
	if hex, ok := strings.CutPrefix(digest, "sha256:"); ok && len(hex) >= 12 {
		ref = name + "@sha256:" + hex[:12]
	}
	parts := []string{"`" + ref + "`"}
	if url := g.runURL(); url != "" {
		parts = append(parts, fmt.Sprintf("[Full report](%s)", url))
	}
	return "<sub>" + strings.Join(parts, " · ") + "</sub>\n"
}

const (
	previousStart = "<!-- image-scan:previous -->"
	previousEnd   = "<!-- /image-scan:previous -->"
)

// previousReport is the collapsed block of the report held by an existing comment (without its marker), empty when it has
// no findings. A comment that already keeps one (a fixed one) gives it back as is, the reports do not nest run after run.
func previousReport(content string) string {
	if _, rest, ok := strings.Cut(content, previousStart); ok {
		inner, _, _ := strings.Cut(rest, previousEnd)
		return previousStart + inner + previousEnd
	}
	content = strings.TrimSpace(content)
	// The heading of the comments posted before the title named the image
	if strings.HasPrefix(content, "## Image scan (") {
		_, content, _ = strings.Cut(content, "\n")
		content = strings.TrimSpace(content)
	}
	if content == "" || strings.HasPrefix(content, "✅") || strings.HasPrefix(content, "#### ✅") {
		return ""
	}
	// Those comments also embedded the scanner's report, whose HTML is not balanced
	content, _, _ = strings.Cut(content, "<details><summary>Scanner report</summary>")
	return fmt.Sprintf("%s\n<details><summary>Previous report</summary>\n\n%s\n\n</details>\n%s", previousStart, strings.TrimSpace(content), previousEnd)
}

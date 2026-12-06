package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/roburns/urfluency-cli/internal/report"
	"github.com/roburns/urfluency-cli/pkg/safety"
)

// check scans a repository for signs of malicious behavior before it is run.
// A URL is cloned defensively into a temporary folder that is removed after
// the scan; a local path is read in place. Nothing is executed or uploaded.
func check(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "")
	offlineFlag := fs.Bool("offline", false, "")
	onlineFlag := fs.Bool("online", false, "")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	saved, err := loadSettings()
	if err != nil {
		return fmt.Errorf("read settings (run urfluency init to rewrite them): %w", err)
	}
	offline, err := offlineMode(*offlineFlag, *onlineFlag, saved)
	if err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: check takes one repository URL or path", errUsage)
	}
	target := fs.Arg(0)
	dir := target
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		repoURL, err := safety.ValidateURL(target, nil)
		if err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		tmp, err := os.MkdirTemp("", "urfluency-check-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		dir = filepath.Join(tmp, "repo")
		prog := newProgress(stderr)
		prog.phase("Cloning " + repoURL + " (hooks, submodules, and LFS off)")
		err = safety.Clone(ctx, repoURL, dir, safety.DefaultCloneLimits)
		prog.clear()
		if err != nil {
			return err
		}
		target = repoURL
	}
	deps := make(chan *report.Vulnerabilities, 1)
	go func() { deps <- checkDependencies(ctx, dir, []string{dir}, offline) }()
	r, err := safety.Scan(ctx, dir, safety.DefaultLimits)
	if err != nil {
		return err
	}
	v := <-deps
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Target string `json:"target"`
			safety.Report
			Vulnerabilities *report.Vulnerabilities `json:"vulnerabilities"`
		}{target, r, v})
	}
	writeSafety(stdout, target, r)
	return report.WriteVulnerabilities(stdout, v)
}

func writeSafety(w io.Writer, target string, r safety.Report) {
	fmt.Fprintf(w, "urfluency check · %s · rules %s\n\n", target, r.Version)
	fmt.Fprintf(w, "%s · score %d/100 · %d %s checked", r.Verdict, r.Score, r.Files, plural(r.Files, "file", "files"))
	if r.Truncated {
		fmt.Fprint(w, " (file limit reached; the rest were not read)")
	}
	fmt.Fprint(w, "\n\n")
	// Minor notes never change the verdict, so they are counted and listed
	// apart from the findings that do: a scanner's own tests can hold dozens
	// of sample attacks under "No indicators found".
	var findings, notes []safety.Finding
	minor := map[string]int{}
	for _, f := range r.Findings {
		if f.Note() {
			notes = append(notes, f)
			minor[f.Category]++
		} else {
			findings = append(findings, f)
		}
	}
	for _, c := range r.Counts {
		status := "none found"
		if n := c.Findings - minor[c.Category]; n > 0 {
			status = fmt.Sprintf("%d %s", n, plural(n, "indicator", "indicators"))
		}
		if n := minor[c.Category]; n > 0 {
			status += fmt.Sprintf(" · %d %s", n, plural(n, "minor note", "minor notes"))
		}
		fmt.Fprintf(w, "  %-24s %s\n", c.Title, status)
	}
	if len(findings) > 0 {
		fmt.Fprintln(w, "\nFINDINGS")
	}
	for _, f := range findings {
		where := f.Path
		if f.Line > 0 {
			where = fmt.Sprintf("%s:%d", f.Path, f.Line)
		}
		fmt.Fprintf(w, "  [%s, %s confidence] %s\n    at %s\n", strings.ToUpper(string(f.Severity)), f.Confidence, f.Title, report.TermSafe(where))
		if f.Evidence != "" {
			fmt.Fprintf(w, "    > %s\n", report.TermSafe(f.Evidence))
		}
		fmt.Fprintf(w, "    %s\n", f.Why)
	}
	if len(notes) > 0 {
		fmt.Fprintln(w, "\nMINOR NOTES (weak signals that do not change the verdict; --json lists each one)")
	}
	for _, g := range groupNotes(notes) {
		title := g.title
		if g.count > 1 {
			title = fmt.Sprintf("%s ×%d", title, g.count)
		}
		fmt.Fprintf(w, "  %s\n    at %s\n    %s\n", title, report.TermSafe(g.where()), g.why)
	}
	if len(r.Unread) > 0 {
		fmt.Fprintln(w, "\nNOT READ (too large or unreadable; a file the check cannot read keeps it from saying nothing was found)")
		for _, p := range r.Unread {
			fmt.Fprintf(w, "  %s\n", report.TermSafe(p))
		}
	}
	fmt.Fprintf(w, "\n%s Secrets are reported by type and location, never shown.\n", r.Caveat)
}

// noteGroup is the minor notes for one rule in one file.
type noteGroup struct {
	title, path, why string
	lines            []int
	count            int
}

// groupNotes gathers the notes for a rule in a file into one entry, in the
// order they were found, so a test file full of sample attacks reads as a few
// entries rather than dozens.
func groupNotes(notes []safety.Finding) []*noteGroup {
	type key struct{ path, rule string }
	byKey := map[key]*noteGroup{}
	var groups []*noteGroup
	for _, f := range notes {
		k := key{f.Path, f.Rule}
		g := byKey[k]
		if g == nil {
			g = &noteGroup{title: f.Title, path: f.Path, why: f.Why}
			byKey[k] = g
			groups = append(groups, g)
		}
		g.count++
		if f.Line > 0 {
			g.lines = append(g.lines, f.Line)
		}
	}
	return groups
}

// shownNoteLines is how many line numbers a group of notes names.
const shownNoteLines = 6

// where is the group's file and its first line numbers.
func (g *noteGroup) where() string {
	if len(g.lines) == 0 {
		return g.path
	}
	shown := g.lines[:min(len(g.lines), shownNoteLines)]
	parts := make([]string, len(shown))
	for i, n := range shown {
		parts[i] = strconv.Itoa(n)
	}
	where := g.path + ":" + strings.Join(parts, ", ")
	if more := len(g.lines) - len(shown); more > 0 {
		where += fmt.Sprintf(" and %d more", more)
	}
	return where
}

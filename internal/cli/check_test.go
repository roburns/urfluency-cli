package cli

import (
	"strings"
	"testing"

	"github.com/roburns/urfluency-cli/pkg/safety"
)

// note is a minor note: low severity with low confidence.
func note(rule, title, path string, line int) safety.Finding {
	return safety.Finding{
		Rule: rule, Category: "persistence", Title: title, Severity: safety.Low, Confidence: safety.Weak,
		Path: path, Line: line, Evidence: "the matched line", Why: "In tests, which run only when someone runs them.",
	}
}

func TestCheckListsMinorNotesApartFromFindings(t *testing.T) {
	var shells []safety.Finding
	for line := 1; line <= 8; line++ {
		shells = append(shells, note("safety.reverse-shell", "Opens a reverse shell", "safety/safety_test.go", line))
	}
	counted := safety.Finding{
		Rule: "safety.cron", Category: "persistence", Title: "Installs a scheduled task", Severity: safety.Medium, Confidence: safety.Possible,
		Path: "install.sh", Line: 3, Evidence: "crontab -l", Why: "Keeps code running.",
	}
	tests := []struct {
		name     string
		findings []safety.Finding
		want     []string
		not      []string
	}{
		{
			name:     "notes only",
			findings: shells,
			want: []string{
				"Persistence and abuse    none found · 8 minor notes\n",
				"Secrets                  none found\n",
				"\nMINOR NOTES (weak signals that do not change the verdict; --json lists each one)\n",
				"  Opens a reverse shell ×8\n    at safety/safety_test.go:1, 2, 3, 4, 5, 6 and 2 more\n    In tests, which run only when someone runs them.\n",
			},
			not: []string{"FINDINGS", "8 indicators", "the matched line"},
		},
		{
			name:     "a finding and a note in one category",
			findings: []safety.Finding{counted, note("safety.cron", "Installs a scheduled task", "cron_test.go", 9)},
			want: []string{
				"Persistence and abuse    1 indicator · 1 minor note\n",
				"\nFINDINGS\n  [MEDIUM, medium confidence] Installs a scheduled task\n    at install.sh:3\n    > crontab -l\n",
				"\nMINOR NOTES",
				"  Installs a scheduled task\n    at cron_test.go:9\n",
			},
			not: []string{"×"},
		},
		{
			name:     "a note without a line, in a file named to rewrite the terminal",
			findings: []safety.Finding{note("safety.cron", "Installs a scheduled task", "a\x1b[2Kb_test.sh", 0)},
			want:     []string{`    at a\x1b[2Kb_test.sh` + "\n"},
			not:      []string{"\x1b"},
		},
		{
			name: "nothing found",
			want: []string{"Persistence and abuse    none found\n"},
			not:  []string{"FINDINGS", "MINOR NOTES"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := safety.Report{Verdict: safety.NoIndicators, Score: 90, Findings: tt.findings, Counts: []safety.Count{
				{Category: "persistence", Title: "Persistence and abuse", Findings: len(tt.findings)},
				{Category: "secrets", Title: "Secrets"},
			}}
			var out strings.Builder
			writeSafety(&out, "repo", r)
			for _, want := range tt.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output lacks %q:\n%s", want, out.String())
				}
			}
			for _, not := range tt.not {
				if strings.Contains(out.String(), not) {
					t.Errorf("output has %q:\n%s", not, out.String())
				}
			}
		})
	}
}

package safety

import (
	"slices"
	"strings"
	"testing"

	"github.com/roburns/urfluency-cli/pkg/analysis"
)

// FuzzTestFiles feeds arbitrary bytes, as a test file in each analyzed
// language, to the line rules and the test-file analysis. A scanned
// repository's files are an attacker's to write, so nothing here may panic
// or hang, whatever they hold. It starts from the labelled cases.
func FuzzTestFiles(f *testing.F) {
	var exts []string
	for e := range languages {
		exts = append(exts, e)
	}
	slices.Sort(exts)
	for _, cases := range [][]testFileCase{heldAsText, runs} {
		for _, c := range cases {
			if i := slices.Index(exts, ext(c.path)); i >= 0 {
				f.Add(uint8(i), []byte(payloads.Replace(c.body)))
			}
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, content []byte) {
		e := exts[int(which)%len(exts)]
		if regions, ok := languages[e].lex(content); ok && len(regions) != len(content) {
			t.Fatalf("%s: %d regions for %d bytes", e, len(regions), len(content))
		}
		for _, where := range []string{"tests/case", "examples/case"} {
			for _, fd := range checkFile(analysis.File{Path: where + e, Content: content}) {
				if fd.Why == "" || strings.ContainsRune(fd.Why, 0) {
					t.Fatalf("%s: a finding without a readable reason: %+v", e, fd)
				}
			}
		}
	})
}

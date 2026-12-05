package safety

import (
	"fmt"
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	ts "github.com/tree-sitter/go-tree-sitter"

	"github.com/roburns/urfluency-cli/pkg/parsing"
)

// The safety check reads strings and comments with lexers written by hand,
// because it may not use the C parsers (regions.go). This test measures those
// lexers against the real parsers, on real source: every byte one calls text
// must be text to the other. It needs a folder of repositories, so it runs
// only when URFLUENCY_LEXER_CORPUS names one:
//
//	URFLUENCY_LEXER_CORPUS=~/src go test ./safety -run TestLexersAgainstParsers -v
//
// Two disagreements matter. A lexer that calls code text could hide a call
// that runs a payload; one that calls text code could report a string a test
// only holds. The test fails on either, and prints where.

// anyRegion marks bytes the comparison skips: what the parsers and the lexers
// classify differently on purpose, such as a variable named inside a string.
const anyRegion region = 0xff

// reference says how a parser's tree maps to regions.
type reference struct {
	grammar parsing.Grammar
	text    []string // node kinds whose whole span is string text
	code    []string // kinds inside text that are code again: interpolations
	skip    []string // kinds the comparison leaves out, wherever they are
}

var references = map[string]reference{
	".py": {parsing.Python, []string{"string"}, []string{"interpolation"}, nil},
	".js": {parsing.JavaScript, []string{"string", "template_string", "regex"}, []string{"template_substitution"}, []string{"hash_bang_line"}},
	".ts": {parsing.TypeScript, []string{"string", "template_string", "template_literal_type", "regex"}, []string{"template_substitution", "template_type"}, []string{"hash_bang_line"}},
	".rs": {parsing.Rust, []string{"string_literal", "raw_string_literal", "char_literal"}, nil, nil},
	// A macro's body and an #include's path are not parsed as code.
	".c":  {parsing.C, []string{"string_literal", "char_literal"}, nil, []string{"preproc_arg", "preproc_include", "preproc_call"}},
	".cc": {parsing.CPP, []string{"string_literal", "raw_string_literal", "char_literal"}, nil, []string{"preproc_arg", "preproc_include", "preproc_call"}},
	".cs": {parsing.CSharp, []string{"string_literal", "verbatim_string_literal", "raw_string_literal", "character_literal", "interpolated_string_expression"},
		[]string{"interpolation"}, nil},
	".java": {parsing.Java, []string{"string_literal", "character_literal"}, nil, nil},
	".kt":   {parsing.Kotlin, []string{"string_literal", "multiline_string_literal", "character_literal"}, []string{"interpolation"}, nil},
	// #error("…") is a directive, which the Swift parser does not read as a string.
	".swift": {parsing.Swift, []string{"line_string_literal", "multi_line_string_literal", "raw_string_literal"}, []string{"interpolated_expression"}, []string{"diagnostic"}},
	// $name inside a Dart, shell, PowerShell, or PHP string names a variable:
	// a parser calls it code and the lexers leave it as text.
	".dart": {parsing.Dart, []string{"string_literal"}, nil, []string{"template_substitution"}},
	".sh": {parsing.Bash, []string{"string", "raw_string", "ansi_c_string"}, []string{"command_substitution", "process_substitution"},
		[]string{"heredoc_body", "heredoc_start", "heredoc_end", "simple_expansion", "expansion", "arithmetic_expansion"}},
	".ps1": {parsing.PowerShell, []string{"string_literal", "expandable_string_literal", "expandable_here_string_literal", "verbatim_string_characters", "verbatim_here_string_characters"},
		[]string{"sub_expression"}, []string{"variable", "generic_token", "switch_clause_condition", "command_parameter"}},
	// The <<<WORD that opens a here-document is part of its node; its text is the body.
	".php": {parsing.PHP, []string{"string", "encapsed_string", "heredoc_body", "nowdoc_body", "text"}, nil,
		[]string{"variable_name", "dynamic_variable_name_in_string", "member_access_expression", "subscript_expression",
			"member_call_expression", "function_call_expression", "scoped_call_expression", "conditional_expression", "heredoc_start", "heredoc_end"}},
	".rb": {parsing.Ruby, []string{"string", "bare_string", "string_array", "symbol_array", "delimited_symbol", "heredoc_body", "regex", "character"}, []string{"interpolation"},
		[]string{"heredoc_beginning", "heredoc_end", "uninterpreted"}},
}

func init() {
	for alias, of := range map[string]string{".mjs": ".js", ".cjs": ".js", ".mts": ".ts", ".cts": ".ts", ".h": ".c", ".cpp": ".cc", ".hpp": ".cc", ".bash": ".sh"} {
		references[alias] = references[of]
	}
}

// parsed returns the regions a parser gives src, and the kind of node at an
// offset, or false when the parser could not read the file cleanly and so is
// no reference for it. The caller closes the tree.
func (r reference) parsed(src []byte) ([]region, func(int) string, func(), bool) {
	tree, err := parsing.Parse(r.grammar, src)
	if err != nil {
		return nil, nil, nil, false
	}
	if tree.Root().HasError() {
		tree.Close()
		return nil, nil, nil, false
	}
	kindAt := func(i int) string {
		n := tree.Root().NamedDescendantForByteRange(uint(i), uint(i+1))
		if n == nil {
			return "?"
		}
		if p := n.Parent(); p != nil {
			return p.Kind() + " > " + n.Kind()
		}
		return n.Kind()
	}
	out := make([]region, len(src))
	has := func(kinds []string, k string) bool {
		for _, want := range kinds {
			if k == want {
				return true
			}
		}
		return false
	}
	var walk func(n *ts.Node, inString, interpolated bool)
	walk = func(n *ts.Node, inString, interpolated bool) {
		k, from, to := n.Kind(), int(n.StartByte()), int(n.EndByte())
		if !n.IsNamed() {
			k = "" // a keyword or operator, whose kind is its own text
		}
		switch {
		case has(r.skip, k), interpolated && k == "regex":
			// A regular expression inside an interpolation: the lexers read
			// only the strings nested there, and leave the rest as code.
			fill(out, from, to, anyRegion)
			return
		case strings.Contains(k, "comment"):
			fill(out, from, to, inComment)
			return
		case has(r.text, k):
			fill(out, from, to, inText)
			inString = true
		case inString && has(r.code, k) && to-from > 1 && src[from] == '$' && identByte(src[from+1]):
			// $name names a variable: the lexers leave it as text.
			fill(out, from, to, anyRegion)
			return
		case inString && has(r.code, k):
			fill(out, from, to, inCode)
			inString, interpolated = false, true
		}
		for i := uint(0); i < n.ChildCount(); i++ {
			walk(n.Child(i), inString, interpolated)
		}
	}
	walk(tree.Root(), false, false)
	return out, kindAt, tree.Close, true
}

// goRegions is the reference for Go, from the standard library's scanner.
func goRegions(src []byte) ([]region, bool) {
	out := make([]region, len(src))
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	errs := 0
	s.Init(file, src, func(token.Position, string) { errs++ }, scanner.ScanComments)
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		from := file.Offset(pos)
		switch tok {
		case token.STRING, token.CHAR:
			fill(out, from, from+len(lit), inText)
		case token.COMMENT:
			fill(out, from, from+len(lit), inComment)
		}
	}
	return out, errs == 0
}

type lexerTally struct {
	files, gaveUp, noReference int
	gaveUpOn                   []string
	hidesCode, readsTextAsCode []string // the first places each happened
	hidden, exposed            int      // files where each happened
}

func TestLexersAgainstParsers(t *testing.T) {
	root := os.Getenv("URFLUENCY_LEXER_CORPUS")
	if root == "" {
		t.Skip("set URFLUENCY_LEXER_CORPUS to a folder of repositories")
	}
	tallies := map[string]*lexerTally{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		e := strings.ToLower(filepath.Ext(p))
		lang := languages[e]
		ref, known := references[e]
		if lang == nil || !known && e != ".go" {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil || len(src) == 0 || len(src) > 512<<10 {
			return nil
		}
		if end := strings.Index(string(src), "\n__END__\n"); e == ".rb" && end >= 0 {
			src = src[:end+1] // what follows is data, which the Ruby parser does not mark
		}
		tally := tallies[lang.name]
		if tally == nil {
			tally = &lexerTally{}
			tallies[lang.name] = tally
		}
		tally.files++
		var want []region
		var ok bool
		kindAt := func(int) string { return "" }
		if e == ".go" {
			want, ok = goRegions(src)
		} else {
			var done func()
			if want, kindAt, done, ok = ref.parsed(src); ok {
				defer done()
			}
		}
		if !ok {
			tally.noReference++
			return nil
		}
		got, ok := lang.lex(src)
		rel, _ := filepath.Rel(root, p)
		if !ok {
			tally.gaveUp++
			if len(tally.gaveUpOn) < 3 {
				tally.gaveUpOn = append(tally.gaveUpOn, rel)
			}
			return nil
		}
		where := func(i int) string {
			line := strings.Count(string(src[:i]), "\n") + 1
			from, to := max(0, i-30), min(len(src), i+30)
			return fmt.Sprintf("%s:%d [%s]  …%s…", rel, line, kindAt(i), strings.ReplaceAll(string(src[from:to]), "\n", "⏎"))
		}
		// A letter joined to the quote after it is a string's prefix, as in
		// b"…" or L"…": the parsers count it as the string, the lexers as code.
		prefix := func(i int) bool {
			for ; i < len(src) && i < len(got) && identByte(src[i]); i++ {
			}
			return i < len(src) && (src[i] == '"' || src[i] == '\'') && got[i] == inText
		}
		hid, exposed := false, false
		for i := range src {
			if want[i] == anyRegion || src[i] == ' ' || src[i] == '\t' || src[i] == '\n' || src[i] == '\r' {
				continue
			}
			mineText := got[i] == inText || got[i] == inHereText || got[i] == inComment
			switch {
			case mineText && want[i] == inCode && !hid:
				hid = true
				tally.hidden++
				if len(tally.hidesCode) < 4 {
					tally.hidesCode = append(tally.hidesCode, where(i))
				}
			case got[i] == inCode && want[i] == inText && !exposed && !prefix(i) && strings.IndexByte(`\(){}$#@:`, src[i]) < 0:
				exposed = true
				tally.exposed++
				if len(tally.readsTextAsCode) < 4 {
					tally.readsTextAsCode = append(tally.readsTextAsCode, where(i))
				}
			}
		}
		return nil
	})
	var names []string
	for n := range tallies {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := tallies[n]
		compared := c.files - c.noReference - c.gaveUp
		t.Logf("%-11s %5d files: %5d compared, %4d the parser could not read, %4d the lexer gave up on; calls code text in %d, calls text code in %d",
			n, c.files, compared, c.noReference, c.gaveUp, c.hidden, c.exposed)
		for _, w := range c.gaveUpOn {
			t.Logf("    gave up on: %s", w)
		}
		for _, w := range c.hidesCode {
			t.Logf("    calls code text: %s", w)
		}
		for _, w := range c.readsTextAsCode {
			t.Logf("    calls text code: %s", w)
		}
		if c.hidden > 0 || c.exposed > 0 {
			t.Errorf("%s: the lexer and the parser disagree in %d files", n, c.hidden+c.exposed)
		}
	}
}

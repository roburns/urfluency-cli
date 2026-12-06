package safety

import (
	"bytes"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Lexers for the languages with C-style comments: JavaScript and TypeScript,
// Rust, C and C++, C#, Java, Kotlin, Swift, Dart, and PHP. Each marks
// comments and string text, and leaves as code the parts of a string that
// run: interpolations such as ${…} and \(…).

func at(src []byte, i int, s string) bool {
	return i >= 0 && i+len(s) <= len(src) && string(src[i:i+len(s)]) == s
}

// strSpec says how a string literal ends and what it may hold.
type strSpec struct {
	close     string // the closing delimiter
	esc       byte   // the escape byte, or 0
	doubled   bool   // the delimiter written twice is an escaped delimiter
	multiline bool
	// interp opens an interpolation that holds code, closed by iClose with
	// iOpen nesting inside it: "${" … "}" or `\(` … ")". Empty: none.
	interp        string
	iOpen, iClose byte
	kind          region
	// nested reads a string that starts inside an interpolation, so that its
	// text is text again and its quotes do not end the outer string.
	nested func(src []byte, i int) (int, strSpec)
	// depth counts how many strings this one is nested in.
	depth int
}

// maxNesting bounds strings inside interpolations inside strings, and the
// like. Real code nests a few deep; a file that nests thousands deep is
// written to exhaust the stack, and its lexer gives up on it.
const maxNesting = 64

var (
	doubleQuoted = strSpec{close: `"`, esc: '\\', kind: inText}
	charLiteral  = strSpec{close: `'`, esc: '\\', kind: inText}
)

// scanString marks the string whose opener is src[start:j] and returns the
// offset after its closing delimiter, or -1 when it is not closed.
func scanString(src []byte, out []region, start, j int, s strSpec) int {
	fill(out, start, j, s.kind)
	for j < len(src) {
		switch {
		case s.interp == "{" && at(src, j, "{{"):
			fill(out, j, j+2, s.kind)
			j += 2
		case s.interp != "" && at(src, j, s.interp):
			end := scanInterpolation(src, out, j+len(s.interp), s)
			if end < 0 {
				return -1
			}
			j = end // left as code, but for the strings nested in it
		case s.esc != 0 && src[j] == s.esc:
			fill(out, j, j+2, s.kind)
			j += 2
		case at(src, j, s.close):
			n := len(s.close)
			if s.doubled && at(src, j+n, s.close) {
				fill(out, j, j+2*n, s.kind)
				j += 2 * n
				continue
			}
			fill(out, j, j+n, s.kind)
			return j + n
		case src[j] == '\n' && !s.multiline:
			return -1
		default:
			out[j] = s.kind
			j++
		}
	}
	return -1
}

// scanInterpolation reads the code of an interpolation that starts at j and
// returns the offset after the bracket that closes it, or -1. Strings nested
// in it are marked as the strings they are.
func scanInterpolation(src []byte, out []region, j int, s strSpec) int {
	for depth := 1; j < len(src); {
		if s.nested != nil {
			if n, inner := s.nested(src, j); n > 0 {
				if s.depth >= maxNesting {
					return -1
				}
				inner.nested, inner.depth = s.nested, s.depth+1
				end := scanString(src, out, j, j+n, inner)
				if end < 0 {
					return -1
				}
				j = end
				continue
			}
		}
		// Marked as code, since a caller may have marked the span as text.
		out[j] = inCode
		switch src[j] {
		case s.iOpen:
			depth++
		case s.iClose:
			if depth--; depth == 0 {
				return j + 1
			}
		}
		j++
	}
	return -1
}

// closesOnLine reports whether quote appears again on the line, from j.
func closesOnLine(src []byte, j int, quote byte) bool {
	for ; j < len(src) && src[j] != '\n'; j++ {
		switch src[j] {
		case '\\':
			j++
		case quote:
			return true
		}
	}
	return false
}

// blockEnd returns the offset after the block comment that opens at i, or -1.
func blockEnd(src []byte, i int, nested bool) int {
	depth := 0
	for j := i; j+1 < len(src); j++ {
		switch {
		case src[j] == '/' && src[j+1] == '*' && (nested || depth == 0):
			depth++
			j++
		case src[j] == '*' && src[j+1] == '/':
			if depth--; depth == 0 {
				return j + 2
			}
			j++
		}
	}
	return -1
}

// cLang is what differs between the C-style languages.
type cLang struct {
	nested bool // block comments nest
	// open reports the string or character literal that starts at i: the
	// length of its opener and how it ends. A length of 0 means none.
	open func(src []byte, i int) (int, strSpec)
}

func lexC(l cLang) lexer {
	return func(src []byte) ([]region, bool) {
		out := make([]region, len(src))
		for i := 0; i < len(src); {
			switch c := src[i]; {
			case c == '/' && at(src, i, "//"):
				end := lineEnd(src, i)
				fill(out, i, end, inComment)
				i = end
			case c == '/' && at(src, i, "/*"):
				end := blockEnd(src, i, l.nested)
				if end < 0 {
					return nil, false
				}
				fill(out, i, end, inComment)
				i = end
			default:
				n, s := l.open(src, i)
				if n == 0 {
					i++
					continue
				}
				s.nested = l.open
				end := scanString(src, out, i, i+n, s)
				if end < 0 {
					return nil, false
				}
				i = end
			}
		}
		return out, true
	}
}

func wordStart(src []byte, i int) bool { return i == 0 || !identByte(src[i-1]) }

// Java: text blocks, strings, and character literals.
func javaOpen(src []byte, i int) (int, strSpec) {
	switch {
	case at(src, i, `"""`):
		return 3, strSpec{close: `"""`, esc: '\\', multiline: true, kind: inText}
	case src[i] == '"':
		return 1, doubleQuoted
	case src[i] == '\'' && closesOnLine(src, i+1, '\''):
		return 1, charLiteral
	}
	return 0, strSpec{}
}

// Kotlin: raw strings and strings, both with ${…} templates.
func kotlinOpen(src []byte, i int) (int, strSpec) {
	switch {
	case at(src, i, `"""`):
		return 3, strSpec{close: `"""`, multiline: true, interp: "${", iOpen: '{', iClose: '}', kind: inText}
	case src[i] == '"':
		return 1, strSpec{close: `"`, esc: '\\', interp: "${", iOpen: '{', iClose: '}', kind: inText}
	case src[i] == '\'' && closesOnLine(src, i+1, '\''):
		return 1, charLiteral
	}
	return 0, strSpec{}
}

// C and C++: strings, character literals, and C++ raw strings R"d(…)d". A '
// between digits separates them, as in 1'000.
func cOpen(src []byte, i int) (int, strSpec) {
	switch c := src[i]; {
	case c == 'R' && at(src, i+1, `"`) && (wordStart(src, i) || encodingPrefix(src, i)):
		p := bytes.IndexByte(src[i+2:min(len(src), i+19)], '(')
		if p < 0 {
			return 0, strSpec{}
		}
		return p + 3, strSpec{close: ")" + string(src[i+2:i+2+p]) + `"`, multiline: true, kind: inText}
	case c == '"':
		return 1, doubleQuoted
	case c == '\'' && (wordStart(src, i) || encodingPrefix(src, i)) && closesOnLine(src, i+1, '\''):
		return 1, charLiteral
	}
	return 0, strSpec{}
}

// encodingPrefix reports whether what is at i follows u8, u, U, or L, as in
// LR"(…)" and u8'a'.
func encodingPrefix(src []byte, i int) bool {
	j := i
	for j > 0 && identByte(src[j-1]) {
		j--
	}
	switch string(src[j:i]) {
	case "u8", "u", "U", "L":
		return true
	}
	return false
}

// C#: verbatim @"…", interpolated $"…{code}…", and raw """…""" strings.
func csharpOpen(src []byte, i int) (int, strSpec) {
	j, dollar, verbatim := i, false, false
	for j < len(src) && (src[j] == '$' || src[j] == '@') {
		dollar, verbatim = dollar || src[j] == '$', verbatim || src[j] == '@'
		j++
	}
	if j >= len(src) || src[j] != '"' {
		if src[i] == '\'' && closesOnLine(src, i+1, '\'') {
			return 1, charLiteral
		}
		return 0, strSpec{}
	}
	quotes := 0
	for j+quotes < len(src) && src[j+quotes] == '"' {
		quotes++
	}
	if quotes >= 3 && !verbatim {
		// A raw string. An interpolated one is left as code: its fields run.
		s := strSpec{close: strings.Repeat(`"`, quotes), multiline: true, kind: inText}
		if dollar {
			s.kind = inCode
		}
		return j - i + quotes, s
	}
	s := strSpec{close: `"`, esc: '\\', kind: inText}
	if verbatim {
		s.esc, s.doubled, s.multiline = 0, true, true
	}
	if dollar {
		s.interp, s.iOpen, s.iClose = "{", '{', '}'
	}
	return j - i + 1, s
}

// Swift: strings with \(…) interpolation, multi-line """…""", and raw #"…"#.
func swiftOpen(src []byte, i int) (int, strSpec) {
	j := i
	for j < len(src) && src[j] == '#' {
		j++
	}
	if j >= len(src) || src[j] != '"' {
		return 0, strSpec{}
	}
	quote := `"`
	if at(src, j, `"""`) {
		quote = `"""`
	}
	s := strSpec{close: quote + strings.Repeat("#", j-i), multiline: len(quote) == 3, kind: inText}
	if j == i {
		s.esc, s.interp, s.iOpen, s.iClose = '\\', `\(`, '(', ')'
	}
	return j - i + len(quote), s
}

// Dart: single- or double-quoted strings, tripled for several lines, with
// ${…} interpolation unless raw (r'…').
func dartOpen(src []byte, i int) (int, strSpec) {
	j, raw := i, false
	if src[i] == 'r' && wordStart(src, i) && (at(src, i+1, `"`) || at(src, i+1, `'`)) {
		j, raw = i+1, true
	}
	if src[j] != '"' && src[j] != '\'' {
		return 0, strSpec{}
	}
	quote := string(src[j])
	if at(src, j, quote+quote+quote) {
		quote += quote + quote
	}
	s := strSpec{close: quote, multiline: len(quote) == 3, kind: inText}
	if !raw {
		s.esc, s.interp, s.iOpen, s.iClose = '\\', "${", '{', '}'
	}
	return j - i + len(quote), s
}

// Rust: strings, which may span lines; raw strings r#"…"#; and character
// literals, told from lifetimes such as 'a by their closing quote.
func rustOpen(src []byte, i int) (int, strSpec) {
	switch c := src[i]; {
	case c == '"':
		return 1, strSpec{close: `"`, esc: '\\', multiline: true, kind: inText}
	case c == '\'':
		// From the escape itself, so that in '\\' the second backslash is
		// read as escaped, not as escaping the closing quote.
		if at(src, i+1, `\`) && closesOnLine(src, i+1, '\'') {
			return 1, charLiteral
		}
		if _, size := utf8.DecodeRune(src[i+1:]); size > 0 && at(src, i+1+size, "'") && src[i+1] != '\'' {
			return 1, charLiteral
		}
	case (c == 'r' || c == 'b') && wordStart(src, i):
		j := i
		if src[j] == 'b' {
			j++
		}
		if !at(src, j, "r") {
			break
		}
		hashes := j + 1
		for hashes < len(src) && src[hashes] == '#' {
			hashes++
		}
		if at(src, hashes, `"`) {
			return hashes - i + 1, strSpec{close: `"` + strings.Repeat("#", hashes-j-1), multiline: true, kind: inText}
		}
	}
	return 0, strSpec{}
}

// jsxMarkup is a closing or self-closing tag in code: the file holds JSX,
// whose text this lexer does not read.
var jsxMarkup = regexp.MustCompile(`</[A-Za-z]|/>`)

// jsRegexAfter are the words a regular expression literal can follow.
var jsRegexAfter = map[string]bool{"return": true, "typeof": true, "case": true, "in": true, "of": true, "delete": true,
	"void": true, "throw": true, "new": true, "else": true, "do": true, "instanceof": true, "yield": true, "await": true}

// lexJS marks JavaScript and TypeScript: strings, template literals with
// their ${…} left as code, regular expression literals, and comments. It
// gives up on JSX.
func lexJS(src []byte) ([]region, bool) {
	out := make([]region, len(src))
	start := 0
	if at(src, 0, "#!") {
		start = lineEnd(src, 0)
		fill(out, 0, start, inComment)
	}
	if jsCode(src, out, start, 0) < 0 || jsxMarkup.MatchString(codeBytes(src, out, 0, len(src))) {
		return nil, false
	}
	return out, true
}

// jsCode marks code from i. Inside a template's ${…}, where nesting is above
// zero, it returns the offset after the closing brace; otherwise it runs to
// the end. -1: not closed, or nested too deep.
func jsCode(src []byte, out []region, i int, nesting int) int {
	if nesting > maxNesting {
		return -1
	}
	depth, inTemplate := 0, nesting > 0
	for i < len(src) {
		switch c := src[i]; {
		case at(src, i, "//"):
			end := lineEnd(src, i)
			fill(out, i, end, inComment)
			i = end
		case at(src, i, "/*"):
			end := blockEnd(src, i, false)
			if end < 0 {
				return -1
			}
			fill(out, i, end, inComment)
			i = end
		case c == '"' || c == '\'':
			end := scanString(src, out, i, i+1, strSpec{close: string(c), esc: '\\', kind: inText})
			if end < 0 {
				return -1
			}
			i = end
		case c == '`':
			end := jsTemplate(src, out, i, nesting)
			if end < 0 {
				return -1
			}
			i = end
		case c == '/' && jsRegexAllowed(src, out, i):
			if end := jsRegexEnd(src, i); end > 0 {
				fill(out, i, end, inText)
				i = end
			} else {
				i++
			}
		case inTemplate && c == '{':
			depth++
			i++
		case inTemplate && c == '}':
			if depth == 0 {
				return i + 1
			}
			depth--
			i++
		default:
			i++
		}
	}
	if inTemplate {
		return -1
	}
	return i
}

func jsTemplate(src []byte, out []region, i int, nesting int) int {
	out[i] = inText
	for j := i + 1; j < len(src); {
		switch {
		case src[j] == '\\':
			fill(out, j, j+2, inText)
			j += 2
		case src[j] == '`':
			out[j] = inText
			return j + 1
		case at(src, j, "${"):
			end := jsCode(src, out, j+2, nesting+1)
			if end < 0 {
				return -1
			}
			j = end
		default:
			out[j] = inText
			j++
		}
	}
	return -1
}

// jsRegexAllowed reports whether a / at i can start a regular expression
// rather than divide: it follows an operator, an opening bracket, or a word
// such as return.
func jsRegexAllowed(src []byte, out []region, i int) bool {
	k := i - 1
	for k >= 0 && (out[k] != inCode || src[k] == ' ' || src[k] == '\t' || src[k] == '\n' || src[k] == '\r') {
		k--
	}
	if k < 0 {
		return true
	}
	if identByte(src[k]) {
		start := k
		for start > 0 && identByte(src[start-1]) {
			start--
		}
		return jsRegexAfter[string(src[start:k+1])]
	}
	return strings.IndexByte("(,=:[!&|?{};+-*%<>~^", src[k]) >= 0
}

// jsRegexEnd returns the offset after the regular expression that starts at
// i, with its flags, or 0 when the line holds no end for it.
func jsRegexEnd(src []byte, i int) int {
	inClass := false
	for j := i + 1; j < len(src) && src[j] != '\n'; j++ {
		switch src[j] {
		case '\\':
			j++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if inClass {
				continue
			}
			for j++; j < len(src) && src[j] >= 'a' && src[j] <= 'z'; j++ {
			}
			return j
		}
	}
	return 0
}

// phpOpen reads PHP's quoted strings: single, double with {$…} left as code,
// and backticks, which run a command and so stay code.
func phpOpen(src []byte, i int) (int, strSpec) {
	switch src[i] {
	case '\'':
		return 1, strSpec{close: `'`, esc: '\\', multiline: true, kind: inText}
	case '"':
		return 1, strSpec{close: `"`, esc: '\\', multiline: true, interp: "{$", iOpen: '{', iClose: '}', kind: inText}
	case '`':
		return 1, strSpec{close: "`", esc: '\\', multiline: true, kind: inCode}
	}
	return 0, strSpec{}
}

var phpHereDoc = regexp.MustCompile(`^<<<[ \t]*(?:"([A-Za-z_]\w*)"|'([A-Za-z_]\w*)'|([A-Za-z_]\w*))[ \t]*\r?\n`)

// lexPHP marks PHP. Outside <?php … ?> a file is output text. Inside,
// backticks run a command, so what they hold stays code.
func lexPHP(src []byte) ([]region, bool) {
	out := make([]region, len(src))
	for i := 0; i < len(src); {
		open := bytes.Index(src[i:], []byte("<?"))
		if open < 0 {
			fill(out, i, len(src), inText)
			break
		}
		fill(out, i, i+open, inText)
		i += open + 2
		for i < len(src) && !at(src, i, "?>") {
			switch c := src[i]; {
			case at(src, i, "//"), c == '#' && !at(src, i, "#["):
				end := lineEnd(src, i)
				if p := bytes.Index(src[i:end], []byte("?>")); p >= 0 {
					end = i + p
				}
				fill(out, i, end, inComment)
				i = end
			case at(src, i, "/*"):
				end := blockEnd(src, i, false)
				if end < 0 {
					return nil, false
				}
				fill(out, i, end, inComment)
				i = end
			case c == '\'' || c == '"' || c == '`':
				n, spec := phpOpen(src, i)
				spec.nested = phpOpen
				end := scanString(src, out, i, i+n, spec)
				if end < 0 {
					return nil, false
				}
				i = end
			case at(src, i, "<<<"):
				m := phpHereDoc.FindSubmatch(src[i:])
				if m == nil {
					i += 3
					continue
				}
				word := string(m[1]) + string(m[2]) + string(m[3])
				body := i + len(m[0])
				end := -1
				for line := body; line < len(src); line = lineEnd(src, line) + 1 {
					if text := bytes.TrimLeft(src[line:lineEnd(src, line)], " \t"); bytes.HasPrefix(text, []byte(word)) && (len(text) == len(word) || !identByte(text[len(word)])) {
						end = line
						break
					}
				}
				if end < 0 {
					return nil, false
				}
				fill(out, body, end, inText)
				i = end
			default:
				i++
			}
		}
		i += 2
	}
	return out, true
}

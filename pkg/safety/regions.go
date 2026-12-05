package safety

import (
	"bytes"
	"regexp"
	"strings"
)

// region says what a byte of a source file is: code, a comment, or the text
// of a string literal. The test-file analysis (testuse.go) uses it to tell a
// command that runs from the same words held as data.
type region byte

const (
	inCode region = iota
	inComment
	inText
	// inHereText is the body of a shell here-document that no command on its
	// line runs: text written to a file or passed along.
	inHereText
)

// A lexer marks every byte of a file. It reports false when the file's
// strings and comments are not valid in its language: such a file does not
// compile or parse, so a test runner runs nothing in it.
//
// Lexers are written by hand, in Go, on purpose: the safety check runs in the
// process that holds a hosted scan's token, where the C parsers that rate
// code are not allowed (see urfluency-app's scanner/isolate.go).
type lexer func(src []byte) ([]region, bool)

func fill(out []region, from, to int, r region) {
	for i := from; i < to && i < len(out); i++ {
		out[i] = r
	}
}

func lineEnd(src []byte, i int) int {
	if n := bytes.IndexByte(src[i:], '\n'); n >= 0 {
		return i + n
	}
	return len(src)
}

// lexGo marks Go's comments, interpreted and raw strings, and rune literals.
func lexGo(src []byte) ([]region, bool) {
	out := make([]region, len(src))
	for i := 0; i < len(src); {
		switch c := src[i]; {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			end := lineEnd(src, i)
			fill(out, i, end, inComment)
			i = end
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			n := bytes.Index(src[i+2:], []byte("*/"))
			if n < 0 {
				return nil, false
			}
			end := i + 2 + n + 2
			fill(out, i, end, inComment)
			i = end
		case c == '`':
			n := bytes.IndexByte(src[i+1:], '`')
			if n < 0 {
				return nil, false
			}
			end := i + 1 + n + 1
			fill(out, i, end, inText)
			i = end
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(src) && src[j] != c {
				if src[j] == '\n' {
					return nil, false
				}
				if src[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(src) {
				return nil, false
			}
			fill(out, i, j+1, inText)
			i = j + 1
		default:
			i++
		}
	}
	return out, true
}

func identByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// pythonPrefixes are the letters that may come before a string's quote.
var pythonPrefixes = map[string]bool{"": true, "r": true, "u": true, "b": true, "br": true, "rb": true,
	"f": true, "fr": true, "rf": true, "t": true, "tr": true, "rt": true}

// lexPython marks Python's comments and strings. In a formatted string (an f
// or t prefix) the replacement fields are code and the rest is text.
func lexPython(src []byte) ([]region, bool) {
	out := make([]region, len(src))
	for i := 0; i < len(src); {
		if src[i] == '#' {
			end := lineEnd(src, i)
			fill(out, i, end, inComment)
			i = end
			continue
		}
		n, s := pythonOpen(src, i)
		if n == 0 {
			i++
			continue
		}
		s.nested = pythonOpen
		end := scanString(src, out, i, i+n, s)
		if end < 0 {
			return nil, false
		}
		i = end
	}
	return out, true
}

// pythonOpen reads a Python string that starts at i, with its prefix.
func pythonOpen(src []byte, i int) (int, strSpec) {
	q := i
	for q < len(src) && q-i < 2 && (src[q] >= 'a' && src[q] <= 'z' || src[q] >= 'A' && src[q] <= 'Z') {
		q++
	}
	if q >= len(src) || src[q] != '"' && src[q] != '\'' {
		return 0, strSpec{}
	}
	prefix := strings.ToLower(string(src[i:q]))
	if !pythonPrefixes[prefix] || q > i && !wordStart(src, i) {
		return 0, strSpec{}
	}
	quote := string(src[q])
	if at(src, q, quote+quote+quote) {
		quote += quote + quote
	}
	s := strSpec{close: quote, esc: '\\', multiline: len(quote) == 3, kind: inText}
	if strings.ContainsAny(prefix, "ft") {
		s.interp, s.iOpen, s.iClose = "{", '{', '}'
	}
	return q - i + len(quote), s
}

// hereDoc starts a here-document: << or <<-, then the word that ends it,
// which may be quoted. <<< is a here-string and is left alone.
var hereDoc = regexp.MustCompile(`^<<(-?)[ \t]*(?:'([A-Za-z_][A-Za-z0-9_]*)'|"([A-Za-z_][A-Za-z0-9_]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))`)

// shellRunsInput is a command that runs what it is given on standard input,
// or wraps a command that may: a here-document fed to one is code.
var shellRunsInput = regexp.MustCompile(`(^|[\s/;|&(])((ba|z|da|k|a)?sh|python[0-9.]*|node|perl|ruby|php|pwsh|powershell|osascript|eval|source|ssh|sudo|su|env|exec|xargs|docker|kubectl|chroot|nsenter)(\s|$)`)

// lexShell marks a POSIX shell script's comments, quoted text, and
// here-documents. A command substitution, $(…) or backticks, is code wherever
// it is, even inside double quotes and across lines, and the strings inside
// it are read in turn. A here-document is text unless a command on its line
// runs its input.
func lexShell(src []byte) ([]region, bool) {
	l := &shellLexer{src: src, out: make([]region, len(src))}
	l.code(0, 0)
	return l.out, !l.broken
}

type shellDoc struct {
	word      string
	stripTabs bool
}

type shellLexer struct {
	src       []byte
	out       []region
	pending   []shellDoc // here-documents whose bodies start on the next line
	lineStart int        // where the current command line starts
	nesting   int        // substitutions inside substitutions
	broken    bool       // a string, substitution, or here-document never closes
}

// code marks code from i up to closer, which is ) for a $(…) substitution,
// ` for backticks, or 0 for the end of the file, and returns the offset
// after it.
func (l *shellLexer) code(i int, closer byte) int {
	// Nested deeper than any real script: stop, and call the script broken,
	// which treats all of it as code.
	if l.nesting++; l.nesting > maxNesting {
		l.broken = true
		return len(l.src)
	}
	defer func() { l.nesting-- }()
	// cases counts the case statements open here: inside one, a ) ends a
	// pattern, as in "x) echo hi ;;", and does not close a substitution.
	src, depth, cases := l.src, 0, 0
	for i < len(src) {
		switch c := src[i]; {
		case (c == 'c' || c == 'e') && shellWordAt(src, i, "case"):
			cases++
			i += 4
		case c == 'e' && shellWordAt(src, i, "esac"):
			cases = max(0, cases-1)
			i += 4
		case c == '\\' && i+1 < len(src):
			i += 2
		case c == '\n':
			line := codeBytes(src, l.out, l.lineStart, i)
			i++
			if len(l.pending) > 0 {
				i = l.hereDocs(i, line)
			}
			l.lineStart = i
		case c == '#' && (i == 0 || strings.IndexByte(" \t\n;(&|", src[i-1]) >= 0):
			end := lineEnd(src, i)
			fill(l.out, i, end, inComment)
			i = end
		case c == '\'':
			n := bytes.IndexByte(src[i+1:], '\'')
			if n < 0 {
				l.broken = true
				fill(l.out, i, len(src), inText)
				return len(src)
			}
			fill(l.out, i, i+n+2, inText)
			i += n + 2
		case c == '"':
			i = l.quoted(i)
		case c == '`' && closer == '`':
			return i + 1
		case c == '`':
			i = l.code(i+1, '`')
		case at(src, i, "$((") || at(src, i, "((") && (i == 0 || src[i-1] != '$'):
			// Arithmetic: << in it shifts, and starts no here-document.
			open := i + 2
			if src[i] == '$' {
				open = i + 3
			}
			if end := arithmeticEnd(src, open); end > 0 {
				i = end
			} else if src[i] == '$' {
				i = l.code(i+2, ')')
			} else {
				depth++
				i++
			}
		case at(src, i, "$("):
			i = l.code(i+2, ')')
		case c == '(':
			depth++
			i++
		case c == ')':
			if closer == ')' && depth == 0 && cases == 0 {
				return i + 1
			}
			depth = max(0, depth-1)
			i++
		case at(src, i, "<<") && !at(src, i, "<<<") && (i == 0 || src[i-1] != '<'):
			m := hereDoc.FindSubmatch(src[i:lineEnd(src, i)])
			if m == nil {
				i += 2
				continue
			}
			l.pending = append(l.pending, shellDoc{string(m[2]) + string(m[3]) + string(m[4]), len(m[1]) > 0})
			i += len(m[0])
			// A quoted word is the document's name, not text.
		default:
			i++
		}
	}
	if closer != 0 || len(l.pending) > 0 {
		l.broken = true
	}
	return i
}

// shellWordAt reports whether the keyword word stands at i as a word of its
// own, where a command can start.
func shellWordAt(src []byte, i int, word string) bool {
	if !at(src, i, word) || i > 0 && strings.IndexByte(" \t\n;(|&", src[i-1]) < 0 {
		return false
	}
	end := i + len(word)
	return end >= len(src) || strings.IndexByte(" \t\n;)", src[end]) >= 0
}

// arithmeticEnd returns the offset after the )) that closes an arithmetic
// expression whose text starts at i, or 0 when the line holds none.
func arithmeticEnd(src []byte, i int) int {
	for depth := 0; i+1 < len(src) && src[i] != '\n'; i++ {
		switch {
		case src[i] == '(':
			depth++
		case src[i] == ')' && depth > 0:
			depth--
		case src[i] == ')' && src[i+1] == ')':
			return i + 2
		}
	}
	return 0
}

// quoted marks the double-quoted string that opens at i and returns the
// offset after it. Substitutions inside it are code.
func (l *shellLexer) quoted(i int) int {
	src := l.src
	l.out[i] = inText
	for i++; i < len(src); {
		switch c := src[i]; {
		case c == '\\' && i+1 < len(src):
			fill(l.out, i, i+2, inText)
			i += 2
		case c == '"':
			l.out[i] = inText
			return i + 1
		case c == '`':
			i = l.code(i+1, '`')
		case at(src, i, "$(("):
			if end := arithmeticEnd(src, i+3); end > 0 {
				i = end
			} else {
				i = l.code(i+2, ')')
			}
		case at(src, i, "$("):
			i = l.code(i+2, ')')
		default:
			l.out[i] = inText
			i++
		}
	}
	l.broken = true
	return i
}

// hereDocs marks the bodies of the pending here-documents, which start at i,
// and returns the offset after the last. line is the code of the command
// line that declared them: any command on it may be what reads them, as in
// cat <<EOF | bash.
func (l *shellLexer) hereDocs(i int, line string) int {
	kind := inHereText
	if shellRunsInput.MatchString(line) {
		kind = inCode
	}
	for _, d := range l.pending {
		for {
			if i >= len(l.src) {
				l.pending = nil
				l.broken = true
				return i
			}
			end := lineEnd(l.src, i)
			text := string(l.src[i:end])
			if d.stripTabs {
				text = strings.TrimLeft(text, "\t")
			}
			if text == d.word {
				i = min(end+1, len(l.src))
				break
			}
			fill(l.out, i, end, kind)
			i = min(end+1, len(l.src))
		}
	}
	l.pending = nil
	return i
}

// codeBytes returns src[from:to] with comments and string text blanked, so
// patterns match only what is code. Offsets and line breaks are kept.
func codeBytes(src []byte, regions []region, from, to int) string {
	b := make([]byte, to-from)
	for i := from; i < to; i++ {
		if regions[i] == inCode || src[i] == '\n' {
			b[i-from] = src[i]
		} else {
			b[i-from] = ' '
		}
	}
	return string(b)
}

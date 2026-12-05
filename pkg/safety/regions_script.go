package safety

import (
	"bytes"
	"regexp"
	"strings"
)

// Lexers for Ruby and PowerShell. Ruby's grammar depends on context in ways
// a lexer cannot always settle, so lexRuby reads the common forms and gives
// up, leaving the file to the older treatment, when a string does not close.

// rubyHereDoc starts a here-document: <<~WORD, <<-WORD, or <<WORD, with the
// word bare (capitalized) or quoted. A backquoted word's body is a command.
var rubyHereDoc = regexp.MustCompile("^<<([~-]?)(?:\"([A-Za-z_]\\w*)\"|'([A-Za-z_]\\w*)'|`([A-Za-z_]\\w*)`|([A-Z_]\\w*))")

// rubyRegexAfter are the words a regular expression literal can follow.
var rubyRegexAfter = map[string]bool{"if": true, "unless": true, "elsif": true, "when": true, "while": true, "until": true,
	"and": true, "or": true, "not": true, "return": true, "puts": true, "print": true, "in": true, "then": true, "do": true}

var rubyPairs = map[byte]byte{'(': ')', '[': ']', '{': '}', '<': '>'}

// lexRuby marks Ruby: comments, quoted strings with #{…} left as code,
// %-literals, here-documents, regular expressions, and the text after
// __END__. Backticks and %x run a command, so what they hold stays code.
func lexRuby(src []byte) ([]region, bool) {
	out := make([]region, len(src))
	type doc struct {
		word   string
		indent bool
		kind   region
		raw    bool // a single-quoted word: #{…} is text too
	}
	var pending []doc
	lineStart := true
	for i := 0; i < len(src); {
		if lineStart {
			lineStart = false
			for len(pending) > 0 && i < len(src) {
				end := lineEnd(src, i)
				line := strings.TrimRight(string(src[i:end]), "\r")
				if pending[0].indent {
					line = strings.TrimLeft(line, " \t")
				}
				if line == pending[0].word {
					pending = pending[1:]
				} else {
					fill(out, i, end, pending[0].kind)
					if !pending[0].raw {
						rubyInterpolations(src, out, i, end, pending[0].kind)
					}
				}
				i = end + 1
			}
			if i >= len(src) {
				break
			}
			if at(src, i, "=begin") {
				end := bytes.Index(src[i:], []byte("\n=end"))
				if end < 0 {
					return nil, false
				}
				end = lineEnd(src, i+end+1)
				fill(out, i, end, inComment)
				i = end
				continue
			}
			if at(src, i, "__END__") && lineEnd(src, i) == i+len("__END__") {
				fill(out, i, len(src), inText)
				break
			}
		}
		switch c := src[i]; {
		case c == '\n':
			lineStart = true
			i++
		case c == '#':
			end := lineEnd(src, i)
			fill(out, i, end, inComment)
			i = end
		case c == '?' && i+2 < len(src) && src[i+1] == '\\' && (i+3 >= len(src) || !identByte(src[i+3])) && rubyValueAt(src, out, i):
			fill(out, i, i+3, inText) // an escaped character, such as ?\t
			i += 3
		case c == '?' && i+1 < len(src) && src[i+1] > ' ' && (i+2 >= len(src) || !identByte(src[i+2])) && rubyValueAt(src, out, i):
			fill(out, i, i+2, inText) // a character, such as ?" or ?#
			i += 2
		case (c == '\'' || c == '"' || c == '`') && i > 0 && src[i-1] == '$':
			i++ // $' and $" are variables
		case c == '\'' || c == '"' || c == '`':
			n, s := rubyOpen(src, i)
			s.nested = rubyOpen
			end := scanString(src, out, i, i+n, s)
			if end < 0 {
				return nil, false
			}
			i = end
		case c == '%':
			end, ok := rubyPercent(src, out, i)
			if !ok {
				return nil, false
			}
			i = max(end, i+1)
		case c == '/' && rubyRegexAllowed(src, out, i):
			if end := jsRegexEnd(src, i); end > 0 {
				fill(out, i, end, inText)
				rubyInterpolations(src, out, i+1, end, inText)
				i = end
			} else {
				i++
			}
		case at(src, i, "<<"):
			m := rubyHereDoc.FindSubmatch(src[i:lineEnd(src, i)])
			// Bare <<WORD after a name or a closing bracket appends or shifts.
			if m == nil || len(m[5]) > 0 && i > 0 && (identByte(src[i-1]) || src[i-1] == ')' || src[i-1] == ']') {
				i += 2
				continue
			}
			kind := inText
			if len(m[4]) > 0 {
				kind = inCode
			}
			pending = append(pending, doc{string(m[2]) + string(m[3]) + string(m[4]) + string(m[5]), len(m[1]) > 0, kind, len(m[3]) > 0})
			i += len(m[0])
		default:
			i++
		}
	}
	return out, len(pending) == 0
}

// rubyOpen reads Ruby's quoted strings: single; double, with #{…} left as
// code; and backticks, which run a command and so stay code.
func rubyOpen(src []byte, i int) (int, strSpec) {
	switch src[i] {
	case '\'':
		return 1, strSpec{close: `'`, esc: '\\', multiline: true, kind: inText}
	case '"':
		return 1, strSpec{close: `"`, esc: '\\', multiline: true, interp: "#{", iOpen: '{', iClose: '}', kind: inText}
	case '`':
		return 1, strSpec{close: "`", esc: '\\', multiline: true, interp: "#{", iOpen: '{', iClose: '}', kind: inCode}
	case '/':
		// A regular expression, which can hold quotes and backticks. Here
		// only what comes before is known: an operator or an opening bracket.
		k := i - 1
		for k >= 0 && (src[k] == ' ' || src[k] == '\t') {
			k--
		}
		if k >= 0 && strings.IndexByte("(,=~!|&{[;:?><+-*%^", src[k]) >= 0 && closesOnLine(src, i+1, '/') {
			return 1, strSpec{close: "/", esc: '\\', kind: inText}
		}
	}
	return 0, strSpec{}
}

// rubyInterpolations marks each #{…} in [from, to), which is already marked
// as kind, as code again, with the strings nested in it as text. One that
// does not close inside the span is left as it was.
func rubyInterpolations(src []byte, out []region, from, to int, kind region) {
	for k := from; k+1 < to; k++ {
		if !at(src, k, "#{") {
			continue
		}
		stop := scanInterpolation(src[:to], out, k+2, strSpec{iOpen: '{', iClose: '}', nested: rubyOpen})
		if stop < 0 {
			fill(out, k, to, kind)
			return
		}
		out[k], out[k+1] = inCode, inCode
		k = stop - 1
	}
}

// rubyPercent marks the %-literal that starts at i, if one does: %q(…),
// %w[…], %r{…} and the rest, or a bare %(…) where a value can start. It
// returns the offset after the literal, or i when there is none, and false
// when one never closes. %x runs a command, so what it holds stays code, and
// #{…} is code in the kinds that interpolate.
func rubyPercent(src []byte, out []region, i int) (int, bool) {
	j, letter := i+1, byte(0)
	if j < len(src) && strings.IndexByte("qQwWiIxrs", src[j]) >= 0 {
		letter = src[j]
		j++
	}
	if j >= len(src) {
		return i, true
	}
	open := src[j]
	closer, paired := rubyPairs[open]
	switch {
	case letter != 0 && !paired && strings.IndexByte("|!/", open) < 0,
		letter == 0 && (!paired || !rubyValueAt(src, out, i)):
		return i, true // the modulo operator
	case !paired:
		closer = open
	}
	kind := inText
	if letter == 'x' {
		kind = inCode
	}
	interpolates := strings.IndexByte("qwis", letter) < 0
	fill(out, i, j+1, kind)
	for k, depth := j+1, 1; k < len(src); {
		switch {
		case src[k] == '\\':
			fill(out, k, k+2, kind)
			k += 2
			continue
		case interpolates && at(src, k, "#{"):
			end := scanInterpolation(src, out, k+2, strSpec{iOpen: '{', iClose: '}', nested: rubyOpen})
			if end < 0 {
				return i, false
			}
			k = end
			continue
		case paired && src[k] == open:
			depth++
		case src[k] == closer:
			depth--
		}
		out[k] = kind
		k++
		if depth == 0 {
			// A regular expression's flags are part of it.
			for letter == 'r' && k < len(src) && src[k] >= 'a' && src[k] <= 'z' {
				out[k] = kind
				k++
			}
			return k, true
		}
	}
	return i, false
}

// rubyOperandAt reports whether a value can start at i: the line opens
// there, or what comes before is an operator, an opening bracket, or a word
// such as if.
func rubyOperandAt(src []byte, out []region, i int) bool {
	k := i - 1
	for k >= 0 && (src[k] == ' ' || src[k] == '\t') {
		k--
	}
	if k < 0 || src[k] == '\n' {
		return true
	}
	if out[k] != inCode {
		return false
	}
	if identByte(src[k]) {
		start := k
		for start > 0 && identByte(src[start-1]) {
			start--
		}
		return rubyRegexAfter[string(src[start:k+1])]
	}
	return strings.IndexByte("(,=~!|&{[;:?><+-*%^", src[k]) >= 0
}

// rubyValueAt reports whether a value can start at i: rubyOperandAt, or it
// follows a name and a space with no space after it, as in "match /x/" or
// "puts %(text)", which Ruby reads as the first argument of a call.
func rubyValueAt(src []byte, out []region, i int) bool {
	if rubyOperandAt(src, out, i) {
		return true
	}
	spaced := i > 0 && (src[i-1] == ' ' || src[i-1] == '\t')
	k := i - 1
	for k >= 0 && (src[k] == ' ' || src[k] == '\t') {
		k--
	}
	return spaced && k >= 0 && identByte(src[k]) && out[k] == inCode && i+1 < len(src) && src[i+1] != ' '
}

// rubyRegexAllowed reports whether a / at i can start a regular expression
// rather than divide.
func rubyRegexAllowed(src []byte, out []region, i int) bool {
	return rubyValueAt(src, out, i) && !at(src, i+1, "=")
}

// lexPowerShell marks PowerShell: comments, quoted strings with $(…) left as
// code, and here-strings.
func lexPowerShell(src []byte) ([]region, bool) {
	out := make([]region, len(src))
	for i := 0; i < len(src); {
		switch c := src[i]; {
		case at(src, i, "<#"):
			end := bytes.Index(src[i:], []byte("#>"))
			if end < 0 {
				return nil, false
			}
			fill(out, i, i+end+2, inComment)
			i += end + 2
		case c == '#' && (i == 0 || strings.IndexByte(" \t\n\r;({", src[i-1]) >= 0):
			end := lineEnd(src, i)
			fill(out, i, end, inComment)
			i = end
		case (at(src, i, "@'") || at(src, i, `@"`)) && strings.TrimRight(string(src[i+2:lineEnd(src, i)]), " \t\r") == "":
			// A here-string ends at a line that starts with its quote and @.
			end := bytes.Index(src[i:], []byte{'\n', src[i+1], '@'})
			if end < 0 {
				return nil, false
			}
			fill(out, i, i+end+3, inText)
			i += end + 3
		case c == '\'' || c == '"':
			n, s := powerShellOpen(src, i)
			s.nested = powerShellOpen
			end := scanString(src, out, i, i+n, s)
			if end < 0 {
				return nil, false
			}
			i = end
		case c == '`':
			i += 2
		default:
			i++
		}
	}
	return out, true
}

// powerShellOpen reads PowerShell's quoted strings: single, and double with
// $(…) left as code.
func powerShellOpen(src []byte, i int) (int, strSpec) {
	switch src[i] {
	case '\'':
		return 1, strSpec{close: `'`, doubled: true, multiline: true, kind: inText}
	case '"':
		return 1, strSpec{close: `"`, esc: '`', doubled: true, multiline: true, interp: "$(", iOpen: '(', iClose: ')', kind: inText}
	}
	return 0, strSpec{}
}

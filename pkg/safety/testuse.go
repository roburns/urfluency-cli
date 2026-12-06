package safety

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/roburns/urfluency-cli/pkg/analysis"
)

// A match in a test or example file is judged by what it would do, not by
// where the file is. It keeps its severity only when all three hold:
//
//  1. the behavior has no innocent use (hostileRules);
//  2. it is code that runs when the file does, not text the file only holds;
//  3. it is not aimed at a placeholder address.
//
// Everything else there is a note, and its reason says what the file is and
// how the matched text is used, so a reader can check it. A scanner's own
// tests hold attack strings as data; an attacker's test has to run them.
//
// Every language the CLI rates is analyzed (languages, below). Other files,
// findings that do not come from a line rule, and files whose strings a lexer
// cannot read keep the older treatment in softenOutsideRuntime: a note,
// without the analysis.

// hostileRules are the behaviors with no innocent use in a test: opening a
// shell to another host, and running code that is decoded or fetched at run
// time. Patterns that are only risky, such as piping an installer into a
// shell or naming a credential file, are common in test setup and stay notes.
var hostileRules = map[string]bool{
	"safety.reverse-shell": true,
	"safety.exec-decoded":  true,
	"safety.exec-fetched":  true,
}

// shellPrograms run their arguments as a script or command line.
var shellPrograms = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "ash": true, "busybox": true,
	"cmd": true, "powershell": true, "pwsh": true, "python": true, "python2": true, "python3": true, "node": true, "perl": true,
	"ruby": true, "php": true, "osascript": true, "env": true, "sudo": true}

// runKind is how a call treats the text it is given.
type runKind int

const (
	runsText      runKind = iota // runs it as a command or as code: os.system, eval
	startsProgram                // starts a program, and runs text only when that program is a shell
	oneArgText                   // runs text when given one argument; otherwise starts a program
)

// runner is a call that can run text.
type runner struct {
	name string // as shown in a reason: os.system
	kind runKind
	// flag, on a startsProgram call, makes it use a shell: shell=True.
	flag *regexp.Regexp
	// chained: the arguments continue through the statement, as in Rust's
	// Command::new("sh").arg("-c").arg(text).
	chained bool
}

func textRunner(name string) runner    { return runner{name: name} }
func programRunner(name string) runner { return runner{name: name, kind: startsProgram} }
func eitherRunner(name string) runner  { return runner{name: name, kind: oneArgText} }

func withFlag(flag string, names ...string) map[string]runner {
	out := map[string]runner{}
	for _, n := range names {
		out[n] = runner{name: n, kind: startsProgram, flag: regexp.MustCompile(flag)}
	}
	return out
}

func runners(sets ...map[string]runner) map[string]runner {
	out := map[string]runner{}
	for _, s := range sets {
		maps.Copy(out, s)
	}
	return out
}

func named(kind func(string) runner, names ...string) map[string]runner {
	out := map[string]runner{}
	for _, n := range names {
		out[n] = kind(n)
	}
	return out
}

// propRunner is a process started by setting properties: its program in one
// statement and its arguments in another, as with C#'s ProcessStartInfo.
type propRunner struct {
	name string
	// program and args end just before the value each is given. Neither may
	// end in \s*: in the code they are matched against, a string's text is
	// blanked to spaces, and the pattern would run through it.
	program, args *regexp.Regexp
}

// scriptLang is a language where every command line runs.
type scriptLang struct {
	// hands is a line that hands text to a shell or an interpreter to run.
	hands *regexp.Regexp
	// uses and runs build the patterns for a variable: named anywhere on a
	// line, and run as a command.
	uses, runs func(name string) *regexp.Regexp
}

type sourceLang struct {
	name string
	lex  lexer
	// exact: the lexer reads the whole language, so a file it rejects is not
	// valid and a test runner runs nothing in it. Otherwise a rejected file
	// keeps the older treatment.
	exact  bool
	script *scriptLang
	// runners maps a call as written to what it is; aliases adds the names a
	// file's imports give them.
	runners map[string]runner
	aliases func(t *testFile, names map[string]runner)
	props   []propRunner
	// parenless: a call may be written without parentheses, as in Ruby.
	parenless bool
	// bound finds the name a statement assigns a string to, in the code that
	// comes before the string on its line.
	bound *regexp.Regexp
}

// assigned is a statement that assigns to a name, in most languages: an
// optional declaration or type, the name, an optional type, and = or :=. The
// string may be the value itself or an element of a list that is, so what
// follows the = may be an opening bracket and the commas between elements
// (the elements before it are strings, blanked in the code this reads).
var assigned = regexp.MustCompile(`^\s*(?:[\w:<>\[\],.?*&\s]+[\s*&])?[$@]?([A-Za-z_]\w*)\s*(?:\[\w*\])?(?:\s*:\s*[^=]+)?\s*:?=\s*(?:[(\[{][\s,]*)?$`)

// listStart is what may stand between an = and the first string of a list.
var listStart = regexp.MustCompile(`^\s*(?:\[\d*\][\w.*]+)?[(\[{]?\s*$`)

// shellHands is a command line that hands text to a shell or an interpreter
// to run: eval, sh -c, python -c, a pipe into a shell, or a here-string.
var shellHands = regexp.MustCompile(`(^|[\s;|&(])(eval|exec|source)\s|(^|[\s;|&(/])((ba|z|da|k|a)?sh|python[0-9.]*|node|perl|ruby|php|pwsh|powershell|osascript)\b[^|;&]*\s-(c|e|r|Command|EncodedCommand)\b|\|\s*(sudo\s+)?((ba|z|da|k|a)?sh|python[0-9.]*|node|perl|ruby)\b|<<<`)

// powerShellHands is the same for PowerShell: Invoke-Expression, a shell
// given -c, a pipe into one, or the call operators & and . before a name.
var powerShellHands = regexp.MustCompile(`(?i)(^|[\s;|&({])(iex|invoke-expression|invoke-command|icm)\b|(^|[\s;|&({])(powershell|pwsh|cmd|bash|sh|wsl|python[0-9.]*|node)(\.exe)?\b[^|;]*\s[-/](c|command|e|enc|encodedcommand)\b|\|\s*(iex|invoke-expression|powershell|pwsh|bash|sh)\b|(^|[;|({])\s*[&.]\s`)

var (
	goLang = &sourceLang{name: "Go", lex: lexGo, exact: true,
		runners: named(programRunner, "exec.Command", "exec.CommandContext", "syscall.Exec", "syscall.ForkExec", "os.StartProcess"),
		aliases: goAliases,
		bound:   regexp.MustCompile(`^\s*(?:var\s+|const\s+)?([A-Za-z_]\w*)(?:\s+[\w.\[\]*]+)?\s*:?=\s*(?:\(|(?:\[\d*\][\w.*]+)?\{[\s,]*)?\s*$`)}
	pythonLang = &sourceLang{name: "Python", lex: lexPython, exact: true,
		runners: pythonCalls, aliases: pythonAliases, bound: assigned}
	shellLang = &sourceLang{name: "shell", lex: lexShell,
		script: &scriptLang{shellHands,
			func(n string) *regexp.Regexp { return compile(`\$(?:` + n + `\b|\{` + n + `\})`) },
			func(n string) *regexp.Regexp {
				return compile(`(?:^|[;&|({]|\b(?:then|do|else)\b)\s*"?\$(?:` + n + `\b|\{` + n + `\})`)
			}},
		bound: regexp.MustCompile(`^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)=$`)}
	powerShellLang = &sourceLang{name: "PowerShell", lex: lexPowerShell,
		script: &scriptLang{powerShellHands,
			func(n string) *regexp.Regexp { return compile(`(?i)\$` + n + `\b`) },
			func(n string) *regexp.Regexp { return compile(`(?i)(?:^|[;|({])\s*[&.]\s*"?\$` + n + `\b`) }},
		bound: regexp.MustCompile(`^\s*\$(?:\w+:)?([A-Za-z_]\w*)\s*=\s*$`)}

	javaScriptLang = &sourceLang{name: "JavaScript", lex: lexJS, runners: jsCalls, aliases: jsAliases, bound: assigned}
	typeScriptLang = &sourceLang{name: "TypeScript", lex: lexJS, runners: jsCalls, aliases: jsAliases, bound: assigned}
	rustLang       = &sourceLang{name: "Rust", lex: lexC(cLang{nested: true, open: rustOpen}),
		runners: map[string]runner{"Command::new": {name: "Command::new", kind: startsProgram, chained: true}},
		aliases: rustAliases, bound: assigned}
	cLanguage = &sourceLang{name: "C", lex: lexC(cLang{open: cOpen}), runners: cCalls, bound: assigned}
	cppLang   = &sourceLang{name: "C++", lex: lexC(cLang{open: cOpen}), runners: cCalls, bound: assigned}
	csharp    = &sourceLang{name: "C#", lex: lexC(cLang{open: csharpOpen}),
		runners: named(programRunner, "Process.Start", "ProcessStartInfo"),
		props:   []propRunner{{"Process.Start", regexp.MustCompile(`\bFileName\s*=`), regexp.MustCompile(`\bArguments\s*=`)}},
		bound:   assigned}
	javaLang = &sourceLang{name: "Java", lex: lexC(cLang{open: javaOpen}),
		runners: named(programRunner, "Runtime.getRuntime().exec", "ProcessBuilder"), aliases: jvmAliases, bound: assigned}
	kotlinLang = &sourceLang{name: "Kotlin", lex: lexC(cLang{nested: true, open: kotlinOpen}),
		runners: named(programRunner, "Runtime.getRuntime().exec", "ProcessBuilder"), aliases: jvmAliases, bound: assigned}
	swiftLang = &sourceLang{name: "Swift", lex: lexC(cLang{nested: true, open: swiftOpen}),
		runners: runners(named(textRunner, "system", "popen"), named(programRunner, "Process.launchedProcess", "NSTask.launchedTask")),
		props: []propRunner{{"Process", regexp.MustCompile(`\b(?:executableURL|launchPath)\s*=(?:\s*URL\s*\(\s*fileURLWithPath\s*:)?`),
			regexp.MustCompile(`\barguments\s*=`)}},
		bound: assigned}
	dartLang = &sourceLang{name: "Dart", lex: lexC(cLang{nested: true, open: dartOpen}),
		runners: withFlag(`\brunInShell\s*:\s*true\b`, "Process.run", "Process.start", "Process.runSync"), bound: assigned}
	phpLang = &sourceLang{name: "PHP", lex: lexPHP,
		runners: runners(named(textRunner, "system", "exec", "shell_exec", "passthru", "popen", "proc_open", "eval", "assert", "create_function"),
			named(programRunner, "pcntl_exec")),
		bound: assigned}
	rubyLang = &sourceLang{name: "Ruby", lex: lexRuby, parenless: true,
		runners: runners(
			named(eitherRunner, "system", "exec", "spawn", "IO.popen", "Kernel.system", "Kernel.exec", "Kernel.spawn", "Process.spawn", "PTY.spawn",
				"Open3.capture2", "Open3.capture2e", "Open3.capture3", "Open3.popen2", "Open3.popen2e", "Open3.popen3", "Open3.pipeline"),
			named(textRunner, "eval", "instance_eval", "class_eval", "module_eval")),
		bound: assigned}
)

var pythonCalls = runners(
	named(textRunner, "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput", "exec", "eval",
		"asyncio.create_subprocess_shell"),
	named(programRunner, "asyncio.create_subprocess_exec", "pty.spawn", "os.posix_spawn", "os.posix_spawnp",
		"os.execl", "os.execle", "os.execlp", "os.execlpe", "os.execv", "os.execve", "os.execvp", "os.execvpe",
		"os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe", "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe"),
	withFlag(`\bshell\s*=\s*True\b`, "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"))

var jsCalls = runners(
	named(textRunner, "eval", "Function", "child_process.exec", "child_process.execSync", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext",
		"execaCommand", "execaCommandSync", "shelljs.exec", "shell.exec"),
	named(eitherRunner, "execa", "execaSync"),
	withFlag(`\bshell\s*:\s*true\b`, "child_process.spawn", "child_process.spawnSync", "child_process.execFile", "child_process.execFileSync"),
	named(programRunner, "Deno.run", "Deno.Command", "Bun.spawn", "Bun.spawnSync"))

var cCalls = runners(
	named(textRunner, "system", "popen", "_popen", "_wsystem"),
	named(programRunner, "execl", "execlp", "execle", "execv", "execvp", "execve", "execvpe", "posix_spawn", "posix_spawnp", "WinExec",
		"ShellExecute", "ShellExecuteA", "ShellExecuteW", "CreateProcess", "CreateProcessA", "CreateProcessW"))

// languages maps a file extension to the language its tests are read as.
var languages = map[string]*sourceLang{
	".go": goLang, ".py": pythonLang,
	".sh": shellLang, ".bash": shellLang, ".zsh": shellLang,
	".ps1": powerShellLang, ".psm1": powerShellLang,
	".js": javaScriptLang, ".mjs": javaScriptLang, ".cjs": javaScriptLang,
	".ts": typeScriptLang, ".mts": typeScriptLang, ".cts": typeScriptLang,
	".rs": rustLang,
	".c":  cLanguage, ".h": cLanguage,
	".cc": cppLang, ".cpp": cppLang, ".cxx": cppLang, ".hpp": cppLang, ".hh": cppLang, ".hxx": cppLang,
	".cs": csharp, ".java": javaLang, ".kt": kotlinLang, ".kts": kotlinLang, ".swift": swiftLang, ".dart": dartLang,
	".php": phpLang, ".phtml": phpLang, ".inc": phpLang,
	".rb": rubyLang, ".rake": rubyLang, ".gemspec": rubyLang, ".ru": rubyLang,
}

func langOf(p string) *sourceLang {
	if base := path.Base(p); base == "Rakefile" || base == "Gemfile" {
		return rubyLang
	}
	return languages[ext(p)]
}

// call is a call that runs text, with the span of its arguments.
type call struct {
	name     string
	line     int
	from, to int
}

// testFile is what the analysis knows about one test or example file.
type testFile struct {
	lang    *sourceLang
	kind    string // "Go test file", "Python example", "shell script in tests"
	src     []byte
	regions []region // nil: the file did not lex
	code    string   // src with comments and string text blanked
	runners []call

	// Computed once, since a hostile file can hold tens of thousands of
	// matches: looking any of these up again for each one would take time
	// that grows with the square of the file's size.
	lineStarts []int          // the offset each line starts at
	closers    map[int]int    // where each opening parenthesis in the code closes
	reach      []int          // reach[i]: the furthest end of runners[:i+1]
	passed     map[string]int // a name in a runner's arguments: the first such runner
	lines      []string       // the source's lines, for a script
	ranLater   map[string]use // a script's answers for a file or variable it runs
}

// newTestFile prepares f for analysis. It returns nil, leaving the file to
// the older treatment, when its language is not analyzed or its strings
// cannot be read.
func newTestFile(f analysis.File, where string) *testFile {
	lang := langOf(f.Path)
	if lang == nil {
		return nil
	}
	t := &testFile{lang: lang, src: f.Content}
	switch {
	case lang.script != nil && where == "tests":
		t.kind = lang.name + " script in tests"
	case lang.script != nil:
		t.kind = "example " + lang.name + " script"
	case where == "tests":
		t.kind = lang.name + " test file"
	default:
		t.kind = lang.name + " example"
	}
	regions, ok := lang.lex(f.Content)
	switch {
	case ok:
		t.regions = regions
		t.code = codeBytes(f.Content, regions, 0, len(f.Content))
		t.index()
		t.runners = t.findRunners()
		t.passed = map[string]int{}
		for i, c := range t.runners {
			reach := c.to
			if i > 0 {
				reach = max(reach, t.reach[i-1])
			}
			t.reach = append(t.reach, reach)
			for _, name := range identifier.FindAllString(t.code[c.from:c.to], -1) {
				if _, ok := t.passed[name]; !ok {
					t.passed[name] = i
				}
			}
		}
	case !lang.exact && lang.script == nil:
		return nil
	}
	return t
}

// index records where lines start and where parentheses close, in one pass.
func (t *testFile) index() {
	t.lineStarts, t.closers = []int{0}, map[int]int{}
	var open []int
	for i := 0; i < len(t.code); i++ {
		switch t.code[i] {
		case '\n':
			t.lineStarts = append(t.lineStarts, i+1)
		case '(':
			open = append(open, i)
		case ')':
			if n := len(open); n > 0 {
				t.closers[open[n-1]] = i
				open = open[:n-1]
			}
		}
	}
}

func (t *testFile) lineOf(offset int) int {
	line, _ := slices.BinarySearch(t.lineStarts, offset+1)
	return line
}

// closing returns the offset of the parenthesis that closes the one at open,
// counting only code, or -1.
func (t *testFile) closing(open int) int {
	if end, ok := t.closers[open]; ok {
		return end
	}
	return -1
}

// maxStatement bounds how far a statement is followed, so a file written as
// one endless statement cannot make each call in it cost the whole file.
const maxStatement = 64 << 10

// statementEnd returns where the statement that holds from ends: at a ; or a
// line break outside brackets, unless the next line continues it with a dot.
func (t *testFile) statementEnd(from int) int {
	depth, limit := 0, min(len(t.code), from+maxStatement)
	for i := from; i < limit; i++ {
		switch c := t.code[i]; {
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth--; depth < 0 {
				return i
			}
		case c == ';' && depth == 0:
			return i
		case c == '\n' && depth == 0:
			if next := strings.TrimLeft(t.code[i:limit], " \t\r\n"); !strings.HasPrefix(next, ".") {
				return i
			}
		}
	}
	return limit
}

// literalAt returns the text of the string literal that starts at or after
// offset, past leading spaces, and whether there is one before any code.
func (t *testFile) literalAt(offset, limit int) (string, bool) {
	for offset < limit && (t.src[offset] == ' ' || t.src[offset] == '\t' || t.src[offset] == '\n') {
		offset++
	}
	if offset >= limit || t.regions[offset] != inText {
		return "", false
	}
	end := offset
	for end < limit && t.regions[end] == inText {
		end++
	}
	lit := string(t.src[offset:end])
	// Past a prefix such as @, $, r#, or R, then without its delimiters.
	if q := strings.IndexAny(lit, "\"'`"); q > 0 && q <= 4 {
		lit = lit[q:]
	}
	return strings.Trim(lit, "\"'`#()"), true
}

// programName is the program a command line or a path names: bash for
// "/bin/bash -c …".
func programName(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		s = f[0]
	}
	return strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(s, `\`, "/"))), ".exe")
}

// shellNames are the names a statement assigns a shell to, such as
// sh := "/bin/sh", so running the name is known to run a shell.
func (t *testFile) shellNames() map[string]bool {
	names := map[string]bool{}
	start := 0
	for _, line := range strings.SplitAfter(t.code, "\n") {
		if eq := strings.LastIndex(line, "="); eq >= 0 {
			if m := t.lang.bound.FindStringSubmatch(line[:eq+1]); m != nil {
				// The value, or the first element of a list: sh, or ["sh", "-c", …].
				first := start + eq + 1
				for first < start+len(line) && t.regions[first] != inText {
					first++
				}
				if lit, ok := t.literalAt(first, start+len(line)); ok && shellPrograms[programName(lit)] && listStart.MatchString(t.code[start+eq+1:first]) {
					names[m[1]] = true
				}
			}
		}
		start += len(line)
	}
	return names
}

var identifier = regexp.MustCompile(`[A-Za-z_]\w*`)

// neverMatches is what compile returns for a pattern that cannot be built.
var neverMatches = regexp.MustCompile(`[^\s\S]`)

// compile builds a pattern that holds text from a scanned file: a name an
// import gives a call, or a file a script writes. That text is an attacker's
// to choose, and can hold bytes that are not UTF-8, which no pattern can.
// Then there is nothing to look for.
func compile(pattern string) *regexp.Regexp {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return neverMatches
	}
	return re
}

// shellProgram reports whether the call whose arguments are [from, to)
// starts a shell or an interpreter: its first string names one, or a name
// before that string was assigned one.
func (t *testFile) shellProgram(from, to int, shells map[string]bool) bool {
	first := from
	for first < to && t.regions[first] != inText {
		first++
	}
	for _, name := range identifier.FindAllString(t.code[from:first], -1) {
		if shells[name] {
			return true
		}
	}
	lit, ok := t.literalAt(first, to)
	return ok && shellPrograms[programName(lit)]
}

// maxRunnerNames bounds the names a file's imports can add to its language's.
const maxRunnerNames = 256

// findRunners returns the calls in the file's code that run text as a
// command or as code. Starting a fixed program that is not a shell, as with
// exec.Command("git", …), does not: its arguments are not run as commands.
func (t *testFile) findRunners() []call {
	if t.lang.script != nil {
		return nil
	}
	var out []call
	shells := t.shellNames()
	names := maps.Clone(t.lang.runners)
	if t.lang.aliases != nil {
		t.lang.aliases(t, names)
	}
	// A file that gives its calls thousands of names is not one to follow.
	if len(names) > maxRunnerNames {
		names = t.lang.runners
	}
	written := make([]string, 0, len(names))
	for n := range names {
		if utf8.ValidString(n) {
			written = append(written, regexp.QuoteMeta(n))
		}
	}
	// Longest first, so exec.CommandContext is not read as exec.Command.
	slices.SortFunc(written, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	for _, m := range compile(`(?:^|[^.\w$@])(`+strings.Join(written, "|")+`)`).FindAllStringSubmatchIndex(t.code, -1) {
		r := names[t.code[m[2]:m[3]]]
		// Past the spaces after the name, read from the source: in the code,
		// a string's text is blanked to spaces too.
		from := m[3]
		for from < len(t.src) && (t.src[from] == ' ' || t.src[from] == '\t') {
			from++
		}
		to := 0
		switch {
		case from < len(t.src) && t.src[from] == '(' && t.regions[from] == inCode:
			if to = t.closing(from); to < 0 {
				continue
			}
			from++
		case t.lang.parenless && from > m[3] && from < len(t.src) &&
			(t.regions[from] == inText || identByte(t.src[from]) || strings.IndexByte(":$@[", t.src[from]) >= 0):
			// Without parentheses the arguments run to the end of the line,
			// and must begin one: system "…", not system = 1.
			to = lineEnd(t.src, from)
		default:
			continue
		}
		if r.chained {
			to = t.statementEnd(to + 1)
		}
		args := t.code[from:to]
		runs := r.kind == runsText ||
			r.kind == oneArgText && topLevelComma(args) < 0 ||
			r.flag != nil && r.flag.MatchString(args) ||
			t.shellProgram(from, to, shells)
		if runs {
			out = append(out, call{r.name, t.lineOf(from), from, to})
		}
	}
	for _, p := range t.lang.props {
		shell := false
		for _, m := range p.program.FindAllStringIndex(t.code, -1) {
			lit, ok := t.literalAt(m[1], lineEnd(t.src, m[1]))
			shell = shell || ok && shellPrograms[programName(lit)]
		}
		if !shell {
			continue
		}
		for _, m := range p.args.FindAllStringIndex(t.code, -1) {
			out = append(out, call{p.name, t.lineOf(m[1]), m[1], t.statementEnd(m[1])})
		}
	}
	return out
}

var goExecImport = regexp.MustCompile(`(?m)^\s*(?:import\s+)?(?:([A-Za-z_]\w*|\.)\s+)?"os/exec"`)

// goAliases adds os/exec's calls under the name a file imports it as.
func goAliases(t *testFile, names map[string]runner) {
	for _, m := range goExecImport.FindAllStringSubmatch(string(t.src), -1) {
		prefix := m[1] + "."
		switch m[1] {
		case "":
			continue
		case ".":
			prefix = ""
		}
		names[prefix+"Command"], names[prefix+"CommandContext"] = names["exec.Command"], names["exec.CommandContext"]
	}
}

var rustCommandAlias = regexp.MustCompile(`\bCommand\s+as\s+([A-Za-z_]\w*)`)

// rustAliases adds Command::new under the name a use declaration gives it.
func rustAliases(t *testFile, names map[string]runner) {
	for _, m := range rustCommandAlias.FindAllStringSubmatch(t.code, -1) {
		names[m[1]+"::new"] = names["Command::new"]
	}
}

var (
	jvmRuntime = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*Runtime\.getRuntime\(\)`)
	jvmBuilder = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*(?:new\s+)?ProcessBuilder\s*\(`)
)

// jvmAliases adds, for Java and Kotlin, the calls made through a variable:
// rt.exec(…) where rt is the runtime, and pb.command(…) on a process builder.
func jvmAliases(t *testFile, names map[string]runner) {
	for _, m := range jvmRuntime.FindAllStringSubmatch(t.code, -1) {
		names[m[1]+".exec"] = names["Runtime.getRuntime().exec"]
	}
	for _, m := range jvmBuilder.FindAllStringSubmatch(t.code, -1) {
		names[m[1]+".command"] = names["ProcessBuilder"]
	}
}

var (
	pythonImport   = regexp.MustCompile(`(?m)^\s*import\s+(.+)$`)
	pythonFromItem = regexp.MustCompile(`(?m)^\s*from\s+(os|subprocess|asyncio|pty)\s+import\s+\(?([^)\n]+)`)
)

// pythonAliases adds the calls of os and subprocess under the names a file
// imports them as: o.system, sp.run, or a bare run.
func pythonAliases(t *testFile, names map[string]runner) {
	of := func(module string) map[string]runner {
		out := map[string]runner{}
		for written, r := range pythonCalls {
			if fn, ok := strings.CutPrefix(written, module+"."); ok {
				out[fn] = r
			}
		}
		return out
	}
	for _, m := range pythonImport.FindAllStringSubmatch(t.code, -1) {
		for _, item := range strings.Split(m[1], ",") {
			if f := strings.Fields(item); len(f) == 3 && f[1] == "as" {
				for fn, r := range of(f[0]) {
					names[f[2]+"."+fn] = r
				}
			}
		}
	}
	for _, m := range pythonFromItem.FindAllStringSubmatch(t.code, -1) {
		fns := of(m[1])
		for _, item := range strings.Split(m[2], ",") {
			f := strings.Fields(item)
			switch {
			case len(f) == 1 && f[0] == "*":
				maps.Copy(names, fns)
			case len(f) == 1 && fns[f[0]].name != "":
				names[f[0]] = fns[f[0]]
			case len(f) == 3 && f[1] == "as" && fns[f[0]].name != "":
				names[f[2]] = fns[f[0]]
			}
		}
	}
}

var (
	jsModule = regexp.MustCompile(`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)|import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"](?:node:)?child_process['"]`)
	jsNamed  = regexp.MustCompile(`(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)|import\s*\{([^}]*)\}\s*from\s*['"](?:node:)?child_process['"]`)
	jsInline = regexp.MustCompile(`require\(\s*['"](?:node:)?child_process['"]\s*\)\.\w+`)
)

// jsAliases adds child_process's calls under the names a file gives them: a
// module name, a destructured or renamed function, or require(…).exec.
func jsAliases(t *testFile, names map[string]runner) {
	of := map[string]runner{}
	for written, r := range jsCalls {
		if fn, ok := strings.CutPrefix(written, "child_process."); ok {
			of[fn] = r
		}
	}
	src := string(t.src)
	for _, m := range jsModule.FindAllStringSubmatch(src, -1) {
		for fn, r := range of {
			names[m[1]+m[2]+"."+fn] = r
		}
	}
	for _, m := range jsNamed.FindAllStringSubmatch(src, -1) {
		for _, item := range strings.Split(m[1]+m[2], ",") {
			f := strings.FieldsFunc(item, func(r rune) bool { return r == ':' || r == ' ' || r == '\t' || r == '\n' })
			switch {
			case len(f) == 1 && of[f[0]].name != "":
				names[f[0]] = of[f[0]]
			case len(f) >= 2 && of[f[0]].name != "":
				names[f[len(f)-1]] = of[f[0]] // exec: run, or exec as run
			}
		}
	}
	// require('child_process').exec(…): the module's name is string text, so
	// the call is registered as its code reads with that text blanked.
	for _, m := range jsInline.FindAllStringIndex(src, -1) {
		if r := of[src[strings.LastIndex(src[:m[1]], ".")+1:m[1]]]; r.name != "" {
			names[t.code[m[0]:m[1]]] = r
		}
	}
}

func topLevelComma(args string) int {
	depth := 0
	for i, c := range args {
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// maxEnclosing bounds how many calls before a string are checked for
// holding it; calls nest a few deep, not hundreds.
const maxEnclosing = 64

// use is how a match is used in its file.
type use struct {
	live bool   // it runs when the file does
	how  string // a clause for the reason, such as "line 12 passes it to os.system"
}

// useOf decides whether the match at [from, to) runs when the file does or
// is text the file only holds.
func (t *testFile) useOf(from, to int) use {
	if t.regions == nil {
		if t.lang.script != nil {
			// A script runs line by line, so one that does not lex still
			// runs up to where it breaks.
			return use{true, fmt.Sprintf("it is in a %s script, which runs as written", t.lang.name)}
		}
		return use{false, fmt.Sprintf("the file is not valid %s, so a test runner cannot run it", t.lang.name)}
	}
	text, comment := true, true
	for i := from; i < to; i++ {
		text = text && (t.regions[i] == inText || t.regions[i] == inHereText)
		comment = comment && t.regions[i] == inComment
	}
	switch {
	case comment:
		return use{false, "it is in a comment"}
	case !text && t.lang.script != nil:
		return use{true, "it is a command in the script, not quoted text"}
	case !text:
		return use{true, "it is code, not text"}
	}
	if t.lang.script != nil {
		return t.scriptTextUse(from)
	}
	// The string literal the match is in.
	start := from
	for start > 0 && t.regions[start-1] == inText {
		start--
	}
	// The runners that start before the string, nearest first, as far back
	// as one of them still reaches it.
	last, _ := slices.BinarySearchFunc(t.runners, start+1, func(c call, at int) int { return cmp.Compare(c.from, at) })
	for i := last - 1; i >= 0 && t.reach[i] > start && last-i <= maxEnclosing; i-- {
		if c := t.runners[i]; start < c.to {
			return use{true, fmt.Sprintf("line %d passes it to %s", c.line, c.name)}
		}
	}
	lineStart := t.lineStarts[t.lineOf(start)-1]
	if m := t.lang.bound.FindStringSubmatch(t.code[lineStart:start]); m != nil {
		if i, ok := t.passed[m[1]]; ok {
			c := t.runners[i]
			return use{true, fmt.Sprintf("it is assigned to %s, which line %d passes to %s", m[1], c.line, c.name)}
		}
	}
	if len(t.runners) > 0 {
		c := t.runners[0]
		return use{false, fmt.Sprintf("it is held as text; line %d runs text as a command (%s), but this text was not seen to reach it", c.line, c.name)}
	}
	return use{false, "it is held as text, and no call that runs text as a command was found in the file"}
}

// redirect finds an output redirection in a command line's code, and
// redirectTarget reads the file it names from the text that follows.
var (
	redirect       = regexp.MustCompile(`(?:^|[^&\d>])(>{1,2})`)
	redirectTarget = regexp.MustCompile(`^\s*(?:"([^"]+)"|'([^']+)'|([^\s;|&<>"']+))`)
)

// scriptTextUse is useOf for quoted text or a here-document in a script.
func (t *testFile) scriptTextUse(from int) use {
	if t.lines == nil {
		t.lines, t.ranLater = strings.SplitAfter(string(t.src), "\n"), map[string]use{}
	}
	lines, starts := t.lines, t.lineStarts
	own := t.lineOf(from) - 1
	lineCode := func(n int) string { return t.code[starts[n] : starts[n]+len(lines[n])] }

	// cmd is the command line the text belongs to: its own, or the one that
	// starts the here-document it is in.
	cmd := own
	held := "it is quoted text that the script does not hand to a shell"
	if t.regions[from] == inHereText {
		for cmd > 0 && (strings.TrimSpace(lines[cmd]) == "" || t.regions[starts[cmd]] == inHereText) {
			cmd--
		}
		held = "the script writes it out as text (a here-document) and does not run it"
	} else if t.lang.script.hands.MatchString(lineCode(own)) {
		return use{true, "the line hands this text to a shell to run"}
	}

	// Written to a file that a shell script then runs.
	for _, m := range redirect.FindAllStringSubmatchIndex(lineCode(cmd), -1) {
		target := redirectTarget.FindStringSubmatch(lines[cmd][m[3]:])
		if t.lang != shellLang || target == nil {
			continue
		}
		file := target[1] + target[2] + target[3]
		if strings.HasPrefix(file, "/dev/") {
			continue
		}
		if u, ok := t.ranLater["file "+file]; ok {
			if u.live {
				return u
			}
			continue
		}
		t.ranLater["file "+file] = use{}
		q := regexp.QuoteMeta(file)
		runs := compile(`(?:^|[\s;|&(])(?:\.|source|exec|(?:ba|z|da|k|a)?sh|python[0-9.]*|node|perl|ruby)\s+(?:-\w+\s+)*["']?` + q +
			`|(?:^|[;&|({]|\b(?:then|do|else)\b)\s*["']?` + q)
		for n, line := range lines {
			if n != cmd && strings.TrimSpace(lineCode(n)) != "" && runs.MatchString(line) {
				t.ranLater["file "+file] = use{true, fmt.Sprintf("the script writes it to %s, which line %d runs", file, n+1)}
				return t.ranLater["file "+file]
			}
		}
	}

	// Assigned to a variable that the script then runs.
	start := from
	for start > starts[own] && t.regions[start-1] == inText {
		start--
	}
	if m := t.lang.bound.FindStringSubmatch(t.code[starts[own]:start]); m != nil && t.regions[from] == inText {
		if u, ok := t.ranLater["name "+m[1]]; ok {
			if u.live {
				return u
			}
			return use{false, held}
		}
		t.ranLater["name "+m[1]] = use{}
		name := regexp.QuoteMeta(m[1])
		used, runs := t.lang.script.uses(name), t.lang.script.runs(name)
		for n, line := range lines {
			if runs.MatchString(line) || used.MatchString(line) && t.lang.script.hands.MatchString(lineCode(n)) {
				t.ranLater["name "+m[1]] = use{true, fmt.Sprintf("it is assigned to %s, which line %d runs", m[1], n+1)}
				return t.ranLater["name "+m[1]]
			}
		}
	}
	return use{false, held}
}

var (
	devTCPHost = regexp.MustCompile(`/dev/tcp/([\w.-]+)/`)
	urlHost    = regexp.MustCompile(`https?://(?:[^/\s"'@]*@)?([^/\s"':)]+)`)
)

// placeholderTarget returns the address a match is aimed at when it reaches
// nothing outside the machine or names no real host: loopback, the
// documentation address ranges, and the reserved example names.
func placeholderTarget(rule, line string) string {
	re := urlHost
	if rule == "safety.reverse-shell" {
		re = devTCPHost
	}
	m := re.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	host := strings.ToLower(m[1])
	for _, p := range []string{"127.", "192.0.2.", "198.51.100.", "203.0.113."} {
		if strings.HasPrefix(host, p) {
			return host
		}
	}
	for _, s := range []string{"localhost", "example.com", "example.org", "example.net", "example", "test", "invalid"} {
		if host == s || strings.HasSuffix(host, "."+s) {
			return host
		}
	}
	if host == "0.0.0.0" {
		return host
	}
	return ""
}

// place sets a finding's severity and reason from how its match is used in a
// test or example file, and marks it placed so softenOutsideRuntime leaves it
// alone. matched is the matched text, and line the line it is on.
func (t *testFile) place(fd Finding, from, to int, matched, line string) Finding {
	u := t.useOf(from, to)
	why := strings.ToLower(fd.Why[:1]) + fd.Why[1:]
	// pty.spawn("/bin/sh") alone starts a local shell, as terminal tools'
	// tests do; it is hostile only as part of a connection.
	hostile := hostileRules[fd.Rule] && !strings.HasPrefix(matched, "pty.spawn")
	target := ""
	if hostile {
		target = placeholderTarget(fd.Rule, line)
	}
	fd.placed = true
	switch {
	case u.live && hostile && target == "":
		// Real: it keeps the severity it would have anywhere else.
		fd.Why = fmt.Sprintf("Runs when this %s runs: %s; %s", t.kind, u.how, why)
		return fd
	case u.live && hostile:
		fd.Why = fmt.Sprintf("Runs when this %s runs, but is aimed at a placeholder address (%s), which reaches nothing outside the machine; %s", t.kind, target, why)
	case u.live:
		fd.Why = fmt.Sprintf("In a %s, which runs only when someone runs it, not on install: %s; %s", t.kind, u.how, why)
	default:
		fd.Why = fmt.Sprintf("Not run by this %s: %s; %s", t.kind, u.how, why)
	}
	fd.Severity, fd.Confidence = Low, Weak
	return fd
}

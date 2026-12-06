package safety

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/roburns/urfluency-cli/pkg/analysis"
)

// lineRule matches single lines of the files it applies to.
type lineRule struct {
	id, category, title, why string
	severity                 Severity
	confidence               Confidence
	re                       *regexp.Regexp
	applies                  func(p string) bool // nil: every text file
}

func ext(p string) string { return strings.ToLower(path.Ext(p)) }

// isDoc reports documentation. HTML is not: browsers run its scripts.
func isDoc(p string) bool {
	switch ext(p) {
	case ".md", ".rst", ".txt", ".adoc":
		return true
	}
	return false
}

func isCode(p string) bool { return !isDoc(p) }

// isScript is where a pipe to a shell runs as written.
func isScript(p string) bool {
	base := path.Base(p)
	switch {
	case base == "Makefile" || base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.") || base == "package.json":
		return true
	case strings.HasPrefix(p, ".github/workflows/"):
		return true
	}
	switch ext(p) {
	case ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".mk":
		return true
	}
	return false
}

// isPHP and isRuby are source files of each language, where their own
// web-shell and evaluation patterns run as written.
func isPHP(p string) bool {
	switch ext(p) {
	case ".php", ".phtml", ".inc":
		return true
	}
	return false
}

func isRuby(p string) bool {
	switch ext(p) {
	case ".rb", ".rake", ".gemspec", ".ru":
		return true
	}
	base := path.Base(p)
	return base == "Gemfile" || base == "Rakefile"
}

var lineRules = []lineRule{
	// PHP and Ruby: code or commands taken straight from a request, and
	// evaluated payloads. These are the shapes web shells take.
	{"safety.php-request-exec", "remote-code", "Runs code or commands taken from a web request",
		"Passing request input straight to eval, assert, or a shell function lets anyone who can reach the page run code on the server: the shape of a PHP web shell.",
		High, Likely, regexp.MustCompile(`(?i)\b(eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*@?\s*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b`), isPHP},
	{"safety.php-eval-decoded", "obfuscation", "Evaluates a decoded or decompressed PHP payload",
		"eval or assert of base64_decode, gzinflate, or str_rot13 output hides the code that runs from anyone reading the file.",
		High, Likely, regexp.MustCompile(`(?i)\b(eval|assert)\s*\(\s*@?\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode)\s*\(`), isPHP},
	{"safety.php-preg-eval", "remote-code", "Regular expression replacement evaluated as PHP (/e)",
		"preg_replace with the /e modifier evaluates the replacement as PHP code; it was removed from PHP 7 because it ran injected code.",
		Medium, Likely, regexp.MustCompile(`\bpreg_replace\s*\(\s*['"]/[^'"]*/[a-zA-Z]*e[a-zA-Z]*['"]`), isPHP},
	{"safety.ruby-eval-fetched", "remote-code", "Evaluates downloaded or decoded Ruby code",
		"eval of a download or a decoded string runs code that is not in the repository and cannot be reviewed.",
		High, Likely, regexp.MustCompile(`\b(eval|instance_eval|class_eval|module_eval)\b\s*\(?\s*(Base64\.(strict_|urlsafe_)?decode64|URI\.open|URI\.parse\([^)]*\)\.read|Net::HTTP\.get|Zlib::Inflate\.inflate|open\(\s*['"]https?:)`), isRuby},
	{"safety.ruby-params-exec", "remote-code", "Runs a command or code from request parameters",
		"Passing params to system, exec, eval, or a backtick lets anyone who can send a request run commands on the server.",
		High, Likely, regexp.MustCompile(`\b(system|exec|spawn|eval|instance_eval|IO\.popen|Open3\.\w+)\b\s*\(?\s*params\[`), isRuby},
	// Remote code execution.
	{"safety.pipe-to-shell", "remote-code", "Downloads a script and runs it",
		"Piping a download straight into a shell runs whatever the server returns, with no chance to read it first.",
		Medium, Possible, regexp.MustCompile(`(?i)\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`), isScript},
	{"safety.pipe-to-shell-docs", "remote-code", "Install instructions pipe a download into a shell",
		"Common in install docs, but the script should be pinned to a version and checked before running.",
		Low, Weak, regexp.MustCompile(`(?i)\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`), isDoc},
	{"safety.powershell-download-exec", "remote-code", "PowerShell downloads and runs code",
		"Invoke-Expression on downloaded content runs remote code directly.",
		High, Likely, regexp.MustCompile(`(?i)\b(iex|invoke-expression)\b\s*\(?\s*\(?\s*(iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+net\.webclient)`), isCode},
	{"safety.exec-decoded", "obfuscation", "Runs decoded or decompressed code",
		"Executing code that is decoded at run time hides what it does from readers and reviewers.",
		High, Likely, regexp.MustCompile(`\b(exec|eval)\s*\(\s*(compile\s*\(\s*)?(base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode|bytes\.fromhex|atob|Buffer\.from)\b`), isCode},
	{"safety.exec-fetched", "remote-code", "Runs code fetched from the network",
		"Evaluating a network response runs whatever the server sends.",
		High, Likely, regexp.MustCompile(`\b(exec|eval)\s*\(\s*(requests\.get|urllib\.request\.urlopen|urlopen|await\s+fetch|fetch)\s*\(`), isCode},

	// Data collection.
	{"safety.chat-webhook", "data-collection", "Sends data to a Discord or Telegram endpoint",
		"Chat webhooks are a common channel for quietly sending stolen data.",
		High, Possible, regexp.MustCompile(`(?i)(discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot)`), isCode},
	{"safety.env-dump", "data-collection", "Serializes every environment variable",
		"Environment variables often hold tokens and keys; collecting all of them is rarely needed.",
		// Copying the environment, as os.environ.copy() or dict(os.environ)
		// for a subprocess, keeps it on the machine; serializing it is what
		// sending it needs.
		Medium, Possible, regexp.MustCompile(`JSON\.stringify\(\s*process\.env\s*[,)]|json\.dumps\(\s*(dict\()?os\.environ\b`), isCode},

	// Credential access.
	{"safety.ssh-keys", "credentials", "Reads SSH private keys",
		"Code that opens ~/.ssh keys can impersonate the user on every server they can reach.",
		Medium, Possible, regexp.MustCompile(`\.ssh/(id_(rsa|ed25519|ecdsa|dsa)|identity)\b`), isCode},
	{"safety.cloud-credentials", "credentials", "Reads cloud or container credentials",
		"Cloud, Kubernetes, and Docker credential files grant access to infrastructure.",
		Medium, Possible, regexp.MustCompile(`\.aws/credentials|\.config/gcloud|application_default_credentials\.json|\.kube/config|\.docker/config\.json`), isCode},
	{"safety.tool-credentials", "credentials", "Reads package or HTTP credential files",
		"Package managers and HTTP clients read .netrc, .npmrc, and .pypirc legitimately; elsewhere it is worth a look.",
		Low, Weak, toolCredentials, isCode},
	{"safety.browser-data", "credentials", "Reads browser profiles",
		"Browser Login Data, Cookies, and Local State files hold saved passwords and sessions.",
		High, Possible, regexp.MustCompile(`(?i)(google[/\\]chrome|chromium|bravesoftware|microsoft[/\\]edge|mozilla[/\\]firefox)[^"'\n]{0,80}(login data|cookies|local state|logins\.json|key4\.db)`), isCode},
	{"safety.keychain", "credentials", "Reads the macOS keychain",
		"Querying the keychain from code can extract saved passwords.",
		Medium, Possible, regexp.MustCompile(`\bsecurity\s+(find-generic-password|find-internet-password|dump-keychain)`), isCode},
	{"safety.crypto-wallets", "credentials", "Looks for cryptocurrency wallets",
		"Wallet files and wallet browser extensions are a frequent target of stealers.",
		High, Possible, regexp.MustCompile(`(?i)(exodus[/\\]exodus\.wallet|electrum[/\\]wallets|nkbihfbeogaeaoehlefnkodbefgpgknn|metamask[/\\]|wallet\.dat\b)`), isCode},

	// Persistence and abuse.
	{"safety.reverse-shell", "persistence", "Opens a reverse shell",
		"Connecting a shell to a remote host gives that host control of the machine.",
		High, Likely, regexp.MustCompile(`/dev/tcp/[\w.-]+/\d+|\bnc(at)?\s+(-\w+\s+)*-[ec]\s+/?(bin/)?(ba)?sh|pty\.spawn\(\s*["']/bin/(ba)?sh`), isCode},
	{"safety.crypto-miner", "persistence", "References a cryptocurrency miner",
		"Mining pools and miners use the machine's resources for someone else.",
		High, Possible, regexp.MustCompile(`(?i)stratum\+(tcp|ssl)://|\bxmrig\b|\bcoinhive\b|\bcryptonight\b`), isCode},
	{"safety.cron", "persistence", "Installs a scheduled task",
		"Writing to crontab or cron directories keeps code running after the program exits.",
		Medium, Possible, regexp.MustCompile(`\bcrontab\s+-|/etc/cron\.|/var/spool/cron`), isCode},
	{"safety.launch-agent", "persistence", "Installs a macOS launch agent",
		"Launch agents and daemons start code at every login or boot.",
		Medium, Possible, regexp.MustCompile(`Library/Launch(Agents|Daemons)`), isCode},
	{"safety.windows-run-key", "persistence", "Adds a Windows startup entry",
		"Run keys start code at every login.",
		Medium, Possible, regexp.MustCompile(`(?i)currentversion\\+run(once)?\b`), isCode},
	{"safety.shell-profile", "persistence", "Appends to a shell startup file",
		"Changing .bashrc or .zshrc runs code in every new terminal.",
		Medium, Possible, regexp.MustCompile(`>>\s*["']?(~|\$HOME|\$\{HOME\})/\.(bashrc|zshrc|bash_profile|profile)`), isScript},
	{"safety.shell-profile-text", "persistence", "Mentions appending to a shell startup file",
		"Usually setup instructions printed for the user, such as shell completions; worth confirming nothing writes it automatically.",
		Low, Weak, regexp.MustCompile(`>>\s*["']?(~|\$HOME|\$\{HOME\})/\.(bashrc|zshrc|bash_profile|profile)`), func(p string) bool { return isCode(p) && !isScript(p) }},

	// Supply chain.
	{"safety.docker-add-url", "supply-chain", "Dockerfile adds a file from a URL",
		"ADD with a URL fetches whatever is there at build time, unpinned and unverified.",
		Low, Possible, regexp.MustCompile(`(?i)^\s*ADD\s+https?://`), func(p string) bool {
			b := path.Base(p)
			return b == "Dockerfile" || strings.HasPrefix(b, "Dockerfile.")
		}},
}

// printedText recognizes lines that print a message: echo, printf, Make's
// $(warning …), $(info …), and $(error …), and Write-Host.
var printedText = regexp.MustCompile(`(?i)^\s*(@?echo\b|printf\b|\$\((warning|info|error)\s|write-host\b)`)

// printedOnly reports whether line prints a message and every match of re is
// part of it: nothing between the print command and a match ends the command
// (;, &, |), redirects it (>), or substitutes a command into it, so
// "echo hi; bash -i …" is not a message. A substitution is $( or ` in a shell;
// in a Makefile, where $(NAME) is a variable, it is $(shell, $$(, or `; in
// PowerShell, any ( runs what it encloses, as in Write-Host (iex …).
func printedOnly(p string, re *regexp.Regexp, line string) bool {
	substitutions := []string{"$(", "`"}
	switch base, e := path.Base(p), ext(p); {
	case base == "Makefile" || e == ".mk":
		substitutions = []string{"$(shell", "$$(", "`"}
	case e == ".ps1" || e == ".psm1":
		substitutions = []string{"(", "`"}
	}
	loc := printedText.FindStringIndex(line)
	if loc == nil {
		return false
	}
	for _, m := range re.FindAllStringIndex(line, -1) {
		if m[0] < loc[1] {
			return false
		}
		between := line[loc[1]:m[0]]
		if strings.ContainsAny(between, ";&|>") || slices.ContainsFunc(substitutions, func(s string) bool { return strings.Contains(between, s) }) {
			return false
		}
	}
	return true
}

// patternStart finds a regular expression built from a string literal:
// Go, Python, JavaScript, Ruby, Java, C#, and Rust, up to the literal's
// opening quote. PHP's preg functions are left out: php-preg-eval matches
// their patterns on purpose.
var patternStart = regexp.MustCompile(`(\bregexp\.(Must)?Compile(POSIX)?|\bre\.(compile|search|match|fullmatch|findall|finditer)|\bRegExp|\bRegexp\.new|\bPattern\.compile|\bnew\s+Regex|\bRegex::new)\s*\(\s*[rRbu@]*(["'\x60])`)

// inPattern reports whether every match of re on line falls inside the string
// literal of a regular expression: a scanner's own rules, which match text
// rather than run it.
func inPattern(re *regexp.Regexp, line string) bool {
	var literals [][2]int
	for _, m := range patternStart.FindAllStringSubmatchIndex(line, -1) {
		open, quote := m[len(m)-1], line[m[len(m)-2]]
		end := open
		for end < len(line) && line[end] != quote {
			if line[end] == '\\' && quote != '`' {
				end++
			}
			end++
		}
		// A literal read back as text, as with re.compile("…").pattern or
		// RegExp("…").source, can be run like any other string.
		if rest := line[min(end, len(line)):]; strings.Contains(rest, ".pattern") || strings.Contains(rest, ".source") {
			return false
		}
		literals = append(literals, [2]int{open, end})
	}
	matches := re.FindAllStringIndex(line, -1)
	if len(literals) == 0 || len(matches) == 0 {
		return false
	}
	for _, m := range matches {
		inside := false
		for _, l := range literals {
			inside = inside || (m[0] >= l[0] && m[1] <= l[1])
		}
		if !inside {
			return false
		}
	}
	return true
}

// lineCommentMarkers returns the markers that start a whole-line comment in
// p's language, and whether it has C-style block comments. Unknown file types
// have none, so no line is skipped as a comment where it might be code.
func lineCommentMarkers(p string) ([]string, bool) {
	switch base := path.Base(p); {
	case base == "Makefile" || base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.") || base == "Gemfile" || base == "Rakefile":
		return []string{"#"}, false
	}
	switch ext(p) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".go", ".java", ".kt", ".kts", ".c", ".h", ".cc",
		".cpp", ".hpp", ".cs", ".rs", ".swift", ".dart", ".scala", ".groovy", ".gradle", ".jsonc":
		return []string{"//"}, true
	case ".css", ".scss", ".less":
		return nil, true
	case ".php":
		return []string{"//", "#"}, true
	case ".py", ".rb", ".rake", ".gemspec", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".pl", ".r", ".yml", ".yaml",
		".toml", ".mk", ".tf", ".cfg", ".conf":
		return []string{"#"}, false
	case ".sql", ".lua", ".hs":
		return []string{"--"}, false
	case ".ini":
		return []string{";", "#"}, false
	case ".bat", ".cmd":
		return []string{"rem ", "::"}, false
	}
	return nil, false
}

// codeOf returns the part of a line that the line rules check, and false for
// a whole-line comment in p's language. A closed block comment at the start
// of a line, as in /**/eval(…), is removed rather than taken to be the line;
// it ends at its first */, so a comment closing the line, as in
// /**/eval(…)/**/, does not swallow the code between.
func codeOf(p, line string) (string, bool) {
	markers, block := lineCommentMarkers(p)
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "#!") {
		return line, true
	}
	// In Ruby, a line of a here-document can start with #{…}, which runs
	// what it holds; a comment that starts that way is rare, so it is read.
	if strings.HasPrefix(t, "#{") && isRuby(p) {
		return line, true
	}
	for _, m := range markers {
		if len(t) >= len(m) && strings.EqualFold(t[:len(m)], m) {
			return "", false
		}
	}
	if block && (strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*")) {
		end := strings.Index(t, "*/")
		if end < 0 || strings.TrimSpace(t[end+2:]) == "" {
			return "", false
		}
		return t[end+2:], true
	}
	return line, true
}

var (
	// Go caps repeat counts at 1000, so 2,000+ characters is two runs.
	longBase64 = regexp.MustCompile(`["'` + "`" + `][A-Za-z0-9+/]{1000}[A-Za-z0-9+/]{1000,}={0,2}["'` + "`" + `]`)
	hexEscapes = regexp.MustCompile(`(\\x[0-9a-fA-F]{2}){80,}`)
)

// mediaPrefixes start the base64 of image, font, audio, video, and PDF
// files, which source embeds as data URIs and test fixtures.
var mediaPrefixes = []string{"iVBORw0KGgo", "/9j/", "R0lGOD", "UklGR", "PHN2Zy", "PD94bWwg", "JVBERi0", "d09GR", "d09GMg", "AAEAAA", "T1RUTw", "AAAAIGZ0eXA", "AAAAGGZ0eXA", "AAAAHGZ0eXA", "T2dnUw", "SUQz", "GkXfo"}

// mediaBase64 reports whether a base64 run is a media file's: it starts
// with one's signature.
func mediaBase64(s string) bool {
	for _, p := range mediaPrefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// around returns a long line from shortly before offset, so its excerpt shows
// the match; short lines are returned whole.
func around(line string, offset int) string {
	if len(line) <= 140 {
		return line
	}
	start := max(0, offset-60)
	for start > 0 && !utf8.RuneStart(line[start]) {
		start--
	}
	return line[start:]
}

// checkFile applies the line rules and the file-level rules to one file.
func checkFile(f analysis.File) []Finding {
	if isBinary(f.Content) {
		if isExecutable(f.Content) {
			return []Finding{{Rule: "safety.executable", Category: "obfuscation", Title: "Committed executable",
				Severity: Medium, Confidence: Possible, Path: f.Path,
				Why: "A compiled program in the repository cannot be read or checked against its source."}}
		}
		return nil
	}
	var out []Finding
	lines := strings.Split(string(f.Content), "\n")
	// In a test or example file a match is judged by how it is used there
	// (testuse.go); the file is lexed only once something matches.
	where, _ := buildOnly(f.Path)
	inTests := where == "tests" || where == "example code"
	var tests *testFile
	lexed := false
	offset := 0
	for i, line := range lines {
		lineStart := offset
		offset += len(line) + 1
		code, ok := line, true
		if isCode(f.Path) {
			code, ok = codeOf(f.Path, line)
		}
		for _, r := range lineRules {
			if !ok || (r.applies != nil && !r.applies(f.Path)) {
				continue
			}
			// The whole line is checked, however long: minified code puts a
			// payload anywhere on it.
			m := r.re.FindStringIndex(code)
			if m == nil {
				continue
			}
			fd := Finding{Rule: r.id, Category: r.category, Title: r.title, Severity: r.severity, Confidence: r.confidence,
				Path: f.Path, Line: i + 1, Evidence: excerpt(around(code, m[0])), Why: r.why}
			// Text printed for a person to read runs nothing by itself.
			if fd.Severity != Low && printedOnly(f.Path, r.re, code) {
				fd.Severity, fd.Confidence = Low, Weak
				fd.Why = "Printed as a message rather than run here; " + strings.ToLower(fd.Why[:1]) + fd.Why[1:]
			}
			// A pattern that looks for the behavior, such as a scanner's rule.
			if fd.Severity != Low && inPattern(r.re, code) {
				fd.Severity, fd.Confidence = Low, Weak
				fd.Why = "Inside a regular expression, which matches text rather than running it; " + strings.ToLower(fd.Why[:1]) + fd.Why[1:]
			}
			if inTests && !fd.Note() {
				if !lexed {
					tests, lexed = newTestFile(f, where), true
				}
				// code is line, or what follows a leading block comment in it.
				if at := strings.LastIndex(line, code); tests != nil && at >= 0 {
					fd = tests.place(fd, lineStart+at+m[0], lineStart+at+m[1], code[m[0]:m[1]], line)
				}
			}
			out = append(out, fd)
		}
		if isCode(f.Path) && !generated(f.Path) {
			if loc := longBase64.FindStringIndex(line); loc != nil && !mediaBase64(line[loc[0]+1:]) {
				out = append(out, Finding{Rule: "safety.encoded-blob", Category: "obfuscation", Title: "Large encoded blob in source",
					Severity: Medium, Confidence: Possible, Path: f.Path, Line: i + 1, Evidence: excerpt(line[:min(len(line), loc[0]+60)]),
					Why: "Kilobytes of base64 in source code often hide a payload that is decoded at run time."})
			}
			if hexEscapes.MatchString(line) {
				out = append(out, Finding{Rule: "safety.hex-escapes", Category: "obfuscation", Title: "Long run of hex-escaped bytes",
					Severity: Medium, Confidence: Possible, Path: f.Path, Line: i + 1, Evidence: excerpt(line),
					Why: "Long hex-escaped strings are a common way to hide code from readers."})
			}
		}
	}
	return append(out, checkCoOccurrence(f, lines)...)
}

// generated reports files where long lines and blobs are expected.
func generated(p string) bool {
	low := strings.ToLower(p)
	for _, s := range []string{".min.js", ".map", ".lock", "-lock.json", ".svg", "/dist/", "/build/", "/vendor/", "/testdata/", "/fixtures/"} {
		if strings.Contains(low, s) || strings.HasPrefix(low, strings.TrimPrefix(s, "/")) {
			return true
		}
	}
	return false
}

// toolCredentials is a path to a package or HTTP credential file in the
// user's home: ~/, a home directory variable or call, a home path, or a path
// join before the file name, so prose that names .npmrc is not code that
// reads it.
var toolCredentials = regexp.MustCompile(`(~[/\\]|\$HOME|\$\{HOME\}|%USERPROFILE%|env\.HOME\b|env\[["']HOME|getenv\(["']HOME|environ(\.get\(|\[)["']HOME|homedir\(\)|expanduser|Path\.home\(\)|UserHomeDir\(\)|home_dir\(\)|/root/|/home/|\.join\(|Join\()[^\n]{0,60}[/\\"' ,]\.(npmrc|pypirc|netrc)\b`)

var (
	collects = regexp.MustCompile(`os\.hostname\(|os\.userInfo\(|os\.networkInterfaces\(|getpass\.getuser\(|socket\.gethostname\(|platform\.node\(|os\.getlogin\(|whoami`)
	sends    = regexp.MustCompile(`\b(fetch|axios\.(post|put)|requests\.(post|put)|http\.request|https\.request|urllib\.request\.urlopen|XMLHttpRequest)\b`)
	hardURL  = regexp.MustCompile(`https?://[a-zA-Z0-9.-]+\.[a-z]{2,}`)
	fetches  = regexp.MustCompile(`\b(fetch|requests\.get|urlopen|http\.get|https\.get|axios\.get)\s*\(`)
	// evaluates is eval, exec, or new Function called as a function, not as
	// a method: regex.exec(…) matches a pattern and model.eval() changes a
	// model's mode; neither runs code.
	evaluates = regexp.MustCompile(`(?:^|[^.\w$])(?:eval|exec)\s*\(|new\s+Function\s*\(`)
)

// checkCoOccurrence flags combinations that are only suspicious together: a
// file that collects machine identity and sends to a hard-coded address, or
// one that both fetches and evaluates code.
func checkCoOccurrence(f analysis.File, lines []string) []Finding {
	if !isCode(f.Path) || generated(f.Path) {
		return nil
	}
	text := string(f.Content)
	firstLine := func(re *regexp.Regexp) (int, string) {
		for i, l := range lines {
			if re.MatchString(l) {
				return i + 1, l
			}
		}
		return 0, ""
	}
	var out []Finding
	if collects.MatchString(text) && sends.MatchString(text) && hardURL.MatchString(text) {
		n, l := firstLine(sends)
		out = append(out, Finding{Rule: "safety.identity-beacon", Category: "data-collection", Title: "Collects machine details and sends them to a fixed address",
			Severity: Medium, Confidence: Possible, Path: f.Path, Line: n, Evidence: excerpt(l),
			Why: "Reading the hostname or username and posting to a hard-coded server is how undisclosed telemetry and stealers report back."})
	}
	if fetches.MatchString(text) && evaluates.MatchString(text) {
		n, l := firstLine(evaluates)
		out = append(out, Finding{Rule: "safety.fetch-and-eval", Category: "remote-code", Title: "Fetches from the network and evaluates code in the same file",
			Severity: Medium, Confidence: Weak, Path: f.Path, Line: n, Evidence: excerpt(l),
			Why: "Worth reading: evaluating text from a network response runs remote code."})
	}
	return out
}

// checkRepository applies rules that read manifests rather than lines.
func checkRepository(files []analysis.File) []Finding {
	var out []Finding
	for _, f := range files {
		switch path.Base(f.Path) {
		case "package.json":
			out = append(out, checkPackageJSON(f)...)
		case "setup.py":
			out = append(out, checkSetupPy(f)...)
		case "requirements.txt":
			out = append(out, checkRequirements(f)...)
		case "composer.json":
			out = append(out, checkComposerJSON(f)...)
		case "Gemfile":
			out = append(out, checkGemfile(f)...)
		case "binding.gyp":
			out = append(out, checkBindingGyp(f)...)
		case "pyproject.toml":
			out = append(out, checkPyproject(f)...)
		}
		if strings.HasSuffix(f.Path, ".gemspec") {
			out = append(out, checkGemspec(f)...)
		}
	}
	return out
}

var risky = regexp.MustCompile(`(?i)\b(curl|wget|node\s+-e|python\s+-c|https?://|eval|base64)\b`)

// installTools are commands install hooks commonly run that are not always
// declared as dependencies: package managers' own steps and build and Git
// hook tools.
var installTools = map[string]bool{
	"husky": true, "lefthook": true, "simple-git-hooks": true, "patch-package": true, "prisma": true, "nuxt": true, "nuxi": true,
	"opencollective": true, "opencollective-postinstall": true, "node-gyp": true, "node-gyp-build": true, "prebuild-install": true,
	"tsc": true, "ngcc": true, "svelte-kit": true, "astro": true, "turbo": true, "lerna": true, "nx": true, "vite": true, "rollup": true,
	"webpack": true, "esbuild": true, "tsup": true, "babel": true, "rimraf": true, "del-cli": true, "is-ci": true, "electron-builder": true,
	"echo": true, "exit": true, "true": true,
}

// scriptSplit separates the commands of an npm script.
var scriptSplit = regexp.MustCompile(`\s*(?:&&|\|\||;|\|)\s*`)

// expandScript returns an npm script with the scripts it runs through npm,
// yarn, pnpm, or bun appended, and whether every command in it runs only a
// declared dependency or a common install tool. A command that runs a file
// from the repository, or anything else, is not a tool.
func expandScript(script string, scripts, deps map[string]string, depth int) (string, bool) {
	expanded, tools := script, true
	for _, cmd := range scriptSplit.Split(strings.TrimSpace(script), -1) {
		words := strings.Fields(cmd)
		for len(words) > 0 && (strings.Contains(words[0], "=") || words[0] == "cross-env") {
			words = words[1:] // FOO=1 or cross-env FOO=1 before the command
		}
		if len(words) == 0 {
			continue
		}
		head := words[0]
		if (head == "npx" || head == "bunx") && len(words) > 1 {
			head = words[1]
		}
		if name, ok := runsScript(words); ok {
			if body, ok := scripts[name]; ok && depth < 3 {
				sub, subTools := expandScript(body, scripts, deps, depth+1)
				expanded += "\n" + sub
				tools = tools && subTools
			}
			continue
		}
		if !installTools[head] && !declared(head, deps) {
			tools = false
		}
	}
	return expanded, tools
}

// runsScript reports the package script a command runs: npm run NAME, yarn
// NAME, pnpm run NAME, or bun run NAME.
func runsScript(words []string) (string, bool) {
	switch {
	case len(words) >= 3 && (words[0] == "npm" || words[0] == "pnpm" || words[0] == "yarn" || words[0] == "bun") && (words[1] == "run" || words[1] == "run-script"):
		return words[2], true
	case len(words) >= 2 && (words[0] == "yarn" || words[0] == "pnpm") && !strings.HasPrefix(words[1], "-") && words[1] != "add" && words[1] != "dlx" && words[1] != "exec":
		return words[1], true
	}
	return "", false
}

// declared reports whether a command is a declared dependency's: its name,
// or a scoped package's last part.
func declared(cmd string, deps map[string]string) bool {
	for name := range deps {
		if name == cmd || strings.HasSuffix(name, "/"+cmd) {
			return true
		}
	}
	return false
}

func checkPackageJSON(f analysis.File) []Finding {
	// Values are decoded one by one, so one that is not a string, which npm
	// ignores, cannot make the whole manifest unreadable to the scan.
	var raw struct {
		Scripts         map[string]json.RawMessage `json:"scripts"`
		Dependencies    map[string]json.RawMessage `json:"dependencies"`
		DevDependencies map[string]json.RawMessage `json:"devDependencies"`
	}
	if json.Unmarshal(f.Content, &raw) != nil {
		return nil
	}
	scripts, deps := stringValues(raw.Scripts), merge(stringValues(raw.Dependencies), stringValues(raw.DevDependencies))
	var out []Finding
	// npm runs prepare scripts on install from Git, and the install hooks on
	// every install.
	for _, hook := range []string{"preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare"} {
		script, ok := scripts[hook]
		if !ok {
			continue
		}
		sev, conf := Medium, Possible
		why := "npm runs " + hook + " scripts automatically during install, before anyone has used the package."
		expanded, tools := expandScript(script, scripts, deps, 0)
		switch {
		case risky.MatchString(expanded):
			sev, conf = High, Likely
		case tools:
			sev, conf = Low, Weak
			why = "npm runs " + hook + " scripts during install; this one runs only the project's declared dependencies and common build tools."
		}
		out = append(out, Finding{Rule: "safety.npm-install-script", Category: "install", Title: "Runs a script when the package is installed",
			Severity: sev, Confidence: conf, Path: f.Path, Line: lineOf(f.Content, `"`+hook+`"`), Evidence: excerpt(hook + ": " + script),
			Why: why})
	}
	for name, spec := range deps {
		if strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://") || strings.HasPrefix(spec, "git+") || strings.HasPrefix(spec, "git://") {
			out = append(out, Finding{Rule: "safety.url-dependency", Category: "supply-chain", Title: "Dependency installed from a URL",
				Severity: Low, Confidence: Possible, Path: f.Path, Line: lineOf(f.Content, `"`+name+`"`), Evidence: excerpt(name + ": " + spec),
				Why: "URL dependencies skip the registry's checks and can change without a version bump."})
		}
		if near := typosquat(name, popularNPM); near != "" {
			out = append(out, typosquatFinding(f, name, near))
		}
	}
	return out
}

// checkComposerJSON reports Composer scripts that run on install. Composer
// runs a project's own scripts on composer install or update; a repository
// someone clones and installs runs them on that machine.
func checkComposerJSON(f analysis.File) []Finding {
	var pkg struct {
		Scripts map[string]json.RawMessage `json:"scripts"`
	}
	if json.Unmarshal(f.Content, &pkg) != nil {
		return nil
	}
	var out []Finding
	// post-root-package-install and post-create-project-cmd run only for
	// composer create-project, not when a cloned repository is installed.
	for _, hook := range []string{"pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd"} {
		raw, ok := pkg.Scripts[hook]
		if !ok {
			continue
		}
		// A script is a string or a list of strings.
		var cmds []string
		if json.Unmarshal(raw, &cmds) != nil {
			var one string
			if json.Unmarshal(raw, &one) != nil {
				continue
			}
			cmds = []string{one}
		}
		script := strings.Join(cmds, " && ")
		sev, conf := Medium, Possible
		switch {
		case risky.MatchString(script) || composerRisky.MatchString(script):
			sev, conf = High, Likely
		case composerOwn(cmds):
			// Only the project's own Composer scripts or framework commands,
			// such as Laravel's @php artisan: worth knowing, rarely a threat.
			sev, conf = Low, Weak
		}
		out = append(out, Finding{Rule: "safety.composer-install-script", Category: "install", Title: "Runs a script when the project is installed",
			Severity: sev, Confidence: conf, Path: f.Path, Line: lineOf(f.Content, `"`+hook+`"`), Evidence: excerpt(hook + ": " + script),
			Why: "Composer runs " + hook + " scripts automatically during composer install or update, before anyone has used the project."})
	}
	return out
}

// composerOwn reports whether every command only references another Composer
// script, Composer itself, or the project's own artisan or bin/console.
func composerOwn(cmds []string) bool {
	for _, c := range cmds {
		c = strings.TrimSpace(c)
		if !(strings.HasPrefix(c, "@composer ") || strings.HasPrefix(c, "@php artisan ") || strings.HasPrefix(c, "@php bin/console ") ||
			(strings.HasPrefix(c, "@") && !strings.ContainsAny(c, " \t"))) {
			return false
		}
	}
	return len(cmds) > 0
}

// composerRisky are commands that run code inline from a Composer script.
var composerRisky = regexp.MustCompile(`(?i)\bphp\s+-r\b|\bbash\s+-c\b|\bsh\s+-c\b`)

var (
	gemSource     = regexp.MustCompile(`(?m)^\s*source\s+['"]http://`)
	gemFromGit    = regexp.MustCompile(`(?m)^\s*gem\s+['"]([^'"]+)['"][^\n]*\b(git|github):\s*['"]`)
	gemExtensions = regexp.MustCompile(`\.extensions\s*(=|<<)`)
)

// checkGemfile reports gem sources that skip the registry's integrity: plain
// HTTP sources and gems taken from a Git repository.
func checkGemfile(f analysis.File) []Finding {
	var out []Finding
	if loc := gemSource.FindIndex(f.Content); loc != nil {
		out = append(out, Finding{Rule: "safety.gem-insecure-source", Category: "supply-chain", Title: "Gems installed from a plain HTTP source",
			Severity: Medium, Confidence: Likely, Path: f.Path, Line: lineAt(f.Content, loc[0]), Evidence: excerpt(string(f.Content[loc[0]:loc[1]])),
			Why: "Over plain HTTP, anyone on the network path can swap the gems that get installed."})
	}
	for _, m := range gemFromGit.FindAllSubmatchIndex(f.Content, -1) {
		out = append(out, Finding{Rule: "safety.url-dependency", Category: "supply-chain", Title: "Dependency installed from a URL",
			Severity: Low, Confidence: Possible, Path: f.Path, Line: lineAt(f.Content, m[0]), Evidence: excerpt(string(f.Content[m[2]:m[3]])),
			Why: "Git dependencies skip the registry's checks and can change without a version bump."})
	}
	return out
}

// checkGemspec reports gems that build native extensions: installing the gem
// runs its extconf.rb on the installing machine.
func checkGemspec(f analysis.File) []Finding {
	loc := gemExtensions.FindIndex(f.Content)
	if loc == nil {
		return nil
	}
	return []Finding{{Rule: "safety.gem-native-extension", Category: "install", Title: "Runs a build script when the gem is installed",
		Severity: Low, Confidence: Possible, Path: f.Path, Line: lineAt(f.Content, loc[0]),
		Why: "A gem with native extensions runs its extconf.rb during gem install; read it before installing."}}
}

var (
	setupCmdclass = regexp.MustCompile(`cmdclass\s*=`)
	setupActions  = regexp.MustCompile(`\b(urllib|requests|subprocess|os\.system|socket|base64)\b`)
)

func checkSetupPy(f analysis.File) []Finding {
	text := string(f.Content)
	var out []Finding
	if setupCmdclass.MatchString(text) {
		sev, conf := Medium, Possible
		if setupActions.MatchString(text) {
			sev, conf = High, Possible
		}
		out = append(out, Finding{Rule: "safety.setup-py-hook", Category: "install", Title: "setup.py overrides install commands",
			Severity: sev, Confidence: conf, Path: f.Path, Line: lineOf(f.Content, "cmdclass"),
			Why: "Custom install commands in setup.py run arbitrary code when the package is installed."})
	} else if setupActions.MatchString(text) {
		n := lineOf(f.Content, setupActions.FindString(text))
		out = append(out, Finding{Rule: "safety.setup-py-actions", Category: "install", Title: "setup.py runs commands or network calls",
			Severity: Medium, Confidence: Possible, Path: f.Path, Line: n,
			Why: "setup.py runs during install; network calls or subprocesses there execute on every installing machine."})
	}
	return out
}

var gypCommand = regexp.MustCompile(`<!@?\(`)

// checkBindingGyp reports command expansions in binding.gyp. npm builds a
// package that has one with node-gyp on install, and node-gyp runs each <!( )
// command while configuring the build.
func checkBindingGyp(f analysis.File) []Finding {
	loc := gypCommand.FindIndex(f.Content)
	if loc == nil {
		return nil
	}
	line := lineAt(f.Content, loc[0])
	text := strings.Split(string(f.Content), "\n")[line-1]
	sev, conf := Medium, Possible
	if risky.MatchString(string(f.Content)) {
		sev, conf = High, Likely
	}
	return []Finding{{Rule: "safety.gyp-command", Category: "install", Title: "binding.gyp runs commands when the package is installed",
		Severity: sev, Confidence: conf, Path: f.Path, Line: line, Evidence: excerpt(text),
		Why: "npm builds native addons on install, and node-gyp runs the commands in <!( ) while configuring the build."}}
}

var backendPath = regexp.MustCompile(`(?m)^\s*backend-path\s*=`)

// checkPyproject reports an in-tree build backend: pip runs the repository's
// own Python code to build it, as it would a setup.py.
func checkPyproject(f analysis.File) []Finding {
	loc := backendPath.FindIndex(f.Content)
	if loc == nil {
		return nil
	}
	return []Finding{{Rule: "safety.pyproject-backend", Category: "install", Title: "pyproject.toml builds with the repository's own code",
		Severity: Medium, Confidence: Possible, Path: f.Path, Line: lineAt(f.Content, loc[0]),
		Why: "An in-tree build backend is Python code from the repository that pip runs when the package is installed."}}
}

var reqName = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)

func checkRequirements(f analysis.File) []Finding {
	var out []Finding
	for _, line := range strings.Split(string(f.Content), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if m := reqName.FindStringSubmatch(line); m != nil {
			if near := typosquat(strings.ToLower(m[1]), popularPyPI); near != "" {
				out = append(out, typosquatFinding(f, m[1], near))
			}
		}
	}
	return out
}

func typosquatFinding(f analysis.File, name, near string) Finding {
	return Finding{Rule: "safety.typosquat", Category: "supply-chain", Title: "Dependency name is one letter from a popular package",
		Severity: Low, Confidence: Weak, Path: f.Path, Line: lineOf(f.Content, name), Evidence: name + " (did you mean " + near + "?)",
		Why: "Typosquatted packages copy a popular name with one letter changed; confirm this is the package you meant."}
}

// stringValues keeps the entries of m whose values are JSON strings.
func stringValues(m map[string]json.RawMessage) map[string]string {
	out := map[string]string{}
	for k, raw := range m {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			out[k] = s
		}
	}
	return out
}

func merge(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func lineOf(content []byte, needle string) int {
	for i, l := range strings.Split(string(content), "\n") {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	return 0
}

// lineAt is the 1-based line of a byte offset in content.
func lineAt(content []byte, offset int) int {
	return bytes.Count(content[:offset], []byte("\n")) + 1
}

// popular packages often typosquatted; a dependency one edit away from one of
// these, and not itself on the list, is flagged.
var (
	popularNPM = []string{"react", "express", "lodash", "axios", "chalk", "commander", "request", "moment", "debug", "webpack", "typescript",
		"eslint", "dotenv", "colors", "electron", "jquery", "underscore", "mongoose", "socket.io", "nodemailer", "bcrypt", "crypto-js",
		"cross-env", "babel-cli", "node-fetch", "discord.js", "puppeteer", "prettier", "nodemon", "vue", "next"}
	popularPyPI = []string{"requests", "numpy", "pandas", "urllib3", "setuptools", "django", "flask", "boto3", "pyyaml", "cryptography",
		"beautifulsoup4", "selenium", "matplotlib", "colorama", "pillow", "scipy", "tensorflow", "pytorch", "openai", "httpx", "aiohttp", "discord.py"}
)

func typosquat(name string, popular []string) string {
	if len(name) < 5 {
		return ""
	}
	for _, p := range popular {
		if name == p {
			return ""
		}
	}
	for _, p := range popular {
		if len(p) >= 5 && editDistance(name, p) == 1 {
			return p
		}
	}
	return ""
}

// editDistance is the optimal string alignment distance: insertions,
// deletions, substitutions, and swaps of adjacent letters each cost one, since
// swapped letters ("lodahs") are a favourite of typosquats.
func editDistance(a, b string) int {
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(a)][len(b)]
}

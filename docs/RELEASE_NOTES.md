# Release notes

What changed in each release of the urFluency CLI, newest first. The release
workflow publishes a version's section as its GitHub release, and the website
shows it at urfluency.com/about/releases.

Each section is headed `## vX.Y.Z (YYYY-MM-DD)`. An optional first paragraph
sums up the release in one line. Each change is a bullet that starts with
`New:`, `Improved:`, `Fixed:`, or `Security:`, written for people who use the
CLI rather than for people who work on it.

## v1.10.3 (2026-12-06)

Scans, scores, and installs work as before. The CLI's source on GitHub starts again from this release, at the same address.

- Improved: The repository at github.com/roburns/urfluency-cli was replaced with a fresh one that starts at this release. Releases before v1.10.3 and their downloads are no longer on GitHub, so a workflow that uses the urFluency GitHub Action at an older tag needs to move to v1.10.3. Homebrew installs and upgrades are unchanged.
- Improved: The C# and PHP parsers are updated to tree-sitter-c-sharp 0.24.0 and tree-sitter-php 0.25.2.

## v1.10.2 (2026-12-05)

Nothing changes in scans, scores, or installs. This release tidies the source for people who read it or build on it.

- Improved: The Go packages that other programs import moved into a pkg folder. A program that imports one changes github.com/roburns/urfluency-cli/NAME to github.com/roburns/urfluency-cli/pkg/NAME. Homebrew and download installs are unchanged.
- Improved: The repository's documents moved into docs and references folders and its build files into tooling, so the README sits under far fewer entries on GitHub. DESIGN.md, CONTRIBUTING.md, and these release notes are now under docs.

## v1.10.1 (2026-11-30)

- Security: urfluency check no longer treats everything in a test or example folder as harmless. A reverse shell, or code that is decoded or fetched and then run, keeps its full severity there when it would run: a command in a script, text passed to a shell or to a call such as os.system, child_process.exec, Runtime.exec, or Command::new("sh"), or text the file assigns or writes to a file and then runs. This covers every language the CLI rates: Go, Python, JavaScript, TypeScript, Rust, C, C++, C#, Java, Kotlin, PHP, Ruby, Swift, Dart, shell, and PowerShell. Before, such code was a minor note and the repository could read "No indicators found".
- Improved: Attack strings that a test only holds as text stay minor notes, as do ordinary setup steps such as piping an installer into a shell, and anything aimed at 127.0.0.1 or an example address. Each of these notes now says how the text is used, for example "held as text, and no call that runs text as a command was found in the file". A file the check cannot read with certainty, such as one with JSX, keeps the older treatment: a minor note without this detail.
- Improved: The CLI's own tests no longer hold a complete reverse-shell line. Test inputs are put together when a test runs, so the source you download contains no working sample.
- New: In check --json, each finding in a test, an example, a CI workflow, or a container build says so in a new "where" field, so a report can show what was found in tests apart from what was found in the project's own code.
- Improved: urfluency check counts minor notes apart from indicators. Each category shows the indicators that decide the verdict, then its minor notes, and the notes are listed under MINOR NOTES, grouped by file and check, with their lines and the reason each one is minor. Before, a project that keeps sample attacks as data in its tests showed dozens of indicators under "No indicators found". check --json is unchanged and still lists every note with its matched line.

## v1.10.0 (2026-11-17)

Anyone can now contribute a check, and a new check is measured before it can affect a rating.

- New: CONTRIBUTING.md explains how to report a wrong finding, fix a check, or add one for any of the supported languages, with a worked example. You can propose a check without writing code.
- New: A new check ships as provisional first. Your local report lists what it finds under "Provisional checks", and scan --json lists it under "provisional" for each language. A provisional check counts toward no score and nothing about it is uploaded. No check is provisional in this release, so your report and ratings are unchanged.
- New: Two tools for people writing checks, run from a clone of the repository: go run ./cmd/syntaxtree prints the syntax tree an analyzer sees for a file, and go run ./cmd/ruletrial tries a check on public repositories you choose and links every place it fires.

## v1.9.4 (2026-11-12)

- Security: Scanning a folder no longer lets that folder's own Git settings run a program. A folder you did not create with git clone, such as a downloaded archive that includes its .git directory, could name a program in .git/config that Git then ran during urfluency scan, upload, and career. Every Git command the CLI runs now overrides those settings. Update before scanning folders from other people. urfluency check on a repository URL was not affected.
- Security: Built with Go 1.27.4, which fixes a crash in Go's web server code (GO-2026-6859).

## v1.9.3 (2026-11-09)

- Security: urfluency career draft and the map step's Vertex AI help check every request against fixed question kinds and a structure-only target, and blank any text that reads as instructions to the AI model before it leaves your computer. urFluency refuses an edited request that tries to change what Vertex is asked, and checks every answer before using it.

## v1.9.2 (2026-11-09)

Checks on every request the CLI sends, and a sturdier LinkedIn import. v1.9.1 had these changes but its downloads were never published, so this is the first release to ship them.

- Improved: urfluency career import takes LinkedIn's archive under any name, the folder your computer unzipped it to, or Positions.csv alone, and finds the two files it needs even when they were renamed. Importing Positions.csv alone keeps the name, headline, and summary from your last import. An archive whose download was interrupted is now reported as damaged, rather than as one without your positions.
- Security: urfluency career import checks the archive before using any of it: a well-formed zip whose files pass their checksums, no links or paths outside it, strict CSV with the expected columns, UTF-8 text, and fields and dates within LinkedIn's own limits. Control and text-direction characters are removed, and the saved profile is checked again whenever a later step reads it.
- Security: Every request the CLI sends urFluency is checked against its schema before it leaves your computer, and urFluency checks the same schema when it arrives. A request that fails is never sent. urfluency login now cleans your device name before sending it, and tells you when a pasted login code isn't one.
- Fixed: urfluency career import now says which LinkedIn download has your positions when given one without them. Only the larger data archive includes Positions.csv; LinkedIn no longer lets you pick profile data alone, and its smaller exports leave it out.
- Fixed: Finding your commits no longer counts Git's own "git stash" identity as yours, which could add another person's stash commits to your work.
- Improved: If brew upgrade urfluency stays on an older version because you installed before the tap moved to roburns/tap, run brew uninstall urfluency && brew install roburns/tap/urfluency. Your settings and sign-in are kept.

## v1.9.0 (2026-11-08)

urfluency career turns your own commits into a LinkedIn profile draft.

- New: urfluency career builds a LinkedIn profile draft from your Git history, in which every sentence cites your commits or an answer you gave. Its steps run in order: import reads your LinkedIn data export, target optionally learns the structure of a profile to follow, map places your commits under your roles by date on a local page, questions asks what commits can't answer, show previews exactly what would be sent, draft writes the draft, and review shows it as paragraphs. Run urfluency help career for the details.
- New: Every step needs you signed in (urfluency login, free), and the steps before draft run on your computer at no cost. draft is for Pro members who turn on career drafts at urfluency.com/account/career. It sends the redacted summary that show displays, never code, file paths, repository names, or links, through urFluency to Google's Vertex AI. Career needs the Homebrew or download build.

## v1.8.3 (2026-11-08)

- Improved: The CLI's Go module is now github.com/roburns/urfluency-cli, matching its home on GitHub, and its README badges use the roburns name. Homebrew and download installs are unchanged.

## v1.8.2 (2026-11-08)

- Improved: The CLI's home on GitHub is now roburns/urfluency-cli, and Homebrew installs it with brew install roburns/tap/urfluency. Update notices, download links, and the links to the clean-agent-code standards use the new name. An existing install keeps upgrading with brew upgrade urfluency, and the old names redirect.

## v1.8.1 (2026-11-08)

- Improved: The CLI's home on GitHub and its Homebrew tap moved to a new account name. Update notices, download links, and the links to the clean-agent-code standards use the new name. An existing install keeps upgrading with brew upgrade urfluency, and the old names redirect.

## v1.8.0 (2026-11-08)

How much code you have now counts toward a language's score.

- Improved: A language's score now weighs how much of your code it rests on. A score from a little code moves toward 50, since a little code is little evidence, and sustained use adds up to 4 points. The same quality in 1,700 lines now rates 60, and in 66,000 lines 67. At 1,000 lines a score counts half, so how far a score moves depends on how much code it rests on and how far it is from 50: 80 on 5,000 lines becomes 76.
- Improved: Expert needs a score of 85, so it now takes a few thousand lines of strong code rather than one small module.

## v1.7.0 (2026-11-06)

A level now states what your code proves you know, apart from its score.

- Improved: A language's level comes from evidence rather than its score. Beginner means basic mistakes at a meaningful rate, such as == None or code after return; Intermediate is competent, conventional code; Advanced and Expert mean the language's advanced parts used correctly, such as protocol methods and decorators in Python, generics and channels in Go, or the object model in JavaScript. A project with many findings can still show advanced command, and its score still shows what to fix.
- Improved: Any amount of code is rated. The 300-line minimum and the cap at Beginner below 2,000 lines are gone: more code makes a rating more certain, never higher, and confidence says how much evidence there is.
- Improved: An idiom counts once used 3 times across 2 files or 2 functions, so a single, well-written module can show it.
- Improved: Advanced constructs of 13 languages count toward the level, and every rule has a tier: fundamental, practice, or advanced. Practice findings, such as a bare except or a complex function, lower the score, never the level.

## v1.6.1 (2026-11-06)

- Security: A crafted Dart file with a long run of invalid UTF-8 could keep the analyzer busy far past its time limit; a few kilobytes took seconds, and the time grew with the square of the file. Invalid bytes are now read as spaces before parsing, so such a file parses at once. Found by the nightly fuzzing; no real Dart file is affected, since Dart source is UTF-8.

## v1.6.0 (2026-11-06)

Old code is judged by the standards of its time.

- Improved: Findings on lines written before a practice was established count for less in your score, and not at all before the practice existed. Python from 2016 is not marked down in full for missing type annotations, and Go from 2019 is not expected to use generics. Each weakness says how many of its findings are legacy; they are still listed, since old code is still worth updating. Problems that were never good practice, such as a bare except, count in full whenever they were written.
- Improved: Idioms newer than most of your code, such as typing.Protocol in Python written before 3.8, weigh less in your idiom range.
- Improved: Ratings name the new model, local-0.4-uncalibrated. Scores can differ from earlier versions, so compare scores from the same model.

## v1.5.2 (2026-11-05)

- Improved: `urfluency check` reads source files up to 32 MB, such as a vendored, generated parser, instead of skipping everything over 2 MB. A large code file is checked like any other, so it no longer leaves the result at Review recommended just for being large.

## v1.5.1 (2026-11-05)

- Security: golang.org/x/sys is updated from v0.27.0 to v0.49.0, which fixes GO-2026-5024 (CVE-2026-39824). The flaw is in a Windows-only function that urfluency does not call, and the release builds for macOS and Linux do not include it; the update clears the finding for anyone checking the CLI's dependencies.

## v1.5.0 (2026-11-04)

A safer login: it can no longer be phished, and a copied token is useless.

- Security: `urfluency login` opens urfluency.com in your browser. You sign in, enter a code we email you, and approve; the login comes straight back to the terminal. Someone who sends you a login link can no longer use your approval. On a machine without a browser, such as over SSH, `urfluency login --no-browser` prints a link to open on any device and asks you to paste the code the page shows.
- Security: Your upload token is bound to a key made for this login and kept in your system keychain (macOS Keychain, Windows Credential Manager, or the Secret Service on Linux), and every upload is signed with it. A copy of the token alone is useless. Where there is no keychain, the key is kept in credentials.json, readable only by you, and login says so; `URFLUENCY_NO_KEYCHAIN=1` chooses that.
- Security: Logins from earlier versions stop working when urfluency.com moves to the new login. Update, then run `urfluency login` again; `upload` and `status` tell you if you need to.
- Improved: `urfluency logout` deletes the login's key along with its token.

## v1.4.0 (2026-11-03)

More of what a reviewer would catch, found by reading 105 average-quality projects the rules were never tuned on, and fewer findings in test code.

- New: Kotlin: e.printStackTrace() instead of a logger. Shell: curl -k and wget --no-check-certificate to anything but this machine. PowerShell: arrays grown with += in a loop, which copies the whole array each time.
- Fixed: go.ignored-error reports errors dropped from ioutil.ReadAll and ioutil.ReadFile, and in var blocks, as in var ( id, _ = strconv.Atoi(s) ).
- Fixed: Gradle and Kotlin Multiplatform test source sets, such as src/jvmTest, src/commonTest, and src/androidUnitTest, count as tests.
- Fixed: Secret checks skip passwords and URL credentials in every kind of test file, including RSpec's spec folders and Kotlin test source sets, and private keys in tests, which are generated for TLS and signing tests. Known token formats, such as AWS and GitHub tokens, are still reported everywhere. kotlin.sql-string-built skips tests.

## v1.3.0 (2026-11-03)

Uploads help tune the rules: they count dismissed findings by rule, never by finding.

- Improved: Uploads say under which rules you dismissed findings, as a count per rule id, so urFluency can see which rules people judge wrong and tune them. They still never say which findings: no file, line, or code. `upload --dry-run` shows exactly what is sent.

## v1.2.2 (2026-11-03)

Fewer false security findings in Python, found by calibrating scores against reviewer ratings.

- Fixed: Python's security checks skip tests, and py.sql-string-built reports a value spliced where SQL expects one, not table and column names, quoted identifiers, or placeholder lists that database backends format in. On Django, SQLAlchemy, Flask, and Requests their findings fell from 327 to 44.

## v1.2.1 (2026-11-03)

Fewer false findings across seven languages, from benchmarking each one against well-known projects.

- Fixed: csharp.blocking-on-task reports .Result, .Wait(), and GetAwaiter().GetResult() in async code and ASP.NET controllers, not in synchronous methods that wrap async ones, such as an override of EF's SaveChanges, nor under a #pragma that disables CA1849 or VSTHRD002 for it. Tests and benchmarks are skipped for it, async void, and insecure serializers.
- Fixed: Folders named UnitTests, IntegrationTests, and FunctionalTests count as tests.
- Fixed: PHP's security checks skip tests. php.include-variable-path and php.command-built report paths and commands built from request input, directly or through a variable, not from a program's own directories, configuration, or escaped arguments. php.sql-string-built reports an interpolated value where SQL expects one, not an expression that builds the statement, such as a column list or a CASE. Have I Been Pwned lookups and HTTP Digest authentication are not password storage.
- Fixed: Ruby's security checks skip tests and specs, Redis and cache calls are not SQL, to_sql is escaped, class_eval and module_eval heredocs that define methods are reported only with request params, VERIFY_NONE behind a verification setting is the operator's choice, and commands in rake tasks and bin, exe, and script folders are developer tooling.
- Fixed: kotlin.global-scope skips tests, and it and kotlin.run-blocking-in-production skip benchmarks, which launch and block to measure coroutines.
- Fixed: shell.unquoted-expansion skips zsh code (a .zsh file, a zsh shebang, or zsh-only syntax), since zsh does not split unquoted expansions; powershell.invoke-expression and powershell.global-variable skip tests; swift.http-url-literal skips documentation catalogs and examples.

## v1.2.0 (2026-11-03)

More accurate findings: fewer false ones across Django, React, and Go, and the official engine can judge a file by the project around it.

- Improved: The official build's engine reads a project's files once before checking them one at a time, so a finding can depend on the rest of the project, such as validation done in another file. Each file is still analyzed in isolation, and nothing leaves your machine.
- Fixed: java.unsafe-deserialization reports objects read from a connection or request (getInputStream()), not a stream a serialization library's API takes or bytes the program wrote itself; java.trust-all-certificates honors @SuppressFBWarnings and @SuppressWarnings and an explicit option to skip verification, such as -noCertificateCheck; java.sql-string-built skips tests.

- Fixed: Django's settings.py, urls.py, wsgi.py, asgi.py, and manage.py are checked again. Their "Generated by 'django-admin startproject'" header made them count as generated code, so findings such as DEBUG = True were never reported. Migrations, which Django does generate, are still skipped.
- Fixed: react.hook-in-condition no longer flags a hook whose call always runs, such as `useTheme() ?? fallback` or `useAuth().user?.name || "guest"`: only the right side of `&&`, `||`, and `??`, and the branches of `?:` and `if`, are conditional.
- Fixed: go.sql-string-built reports a value spliced where SQL expects one (inside quotes, or after a comparison or LIKE), not table and column names, placeholder lists, or integers, which drivers and migrations must format in. On 15 well-known Go projects its findings fell from 82 to 0.
- Fixed: go.tls-insecure-skip-verify, go.sql-string-built, go.shell-command, and go.context-background-in-handler skip tests, and InsecureSkipVerify marked //nolint or #nosec is a reviewed decision.
- Fixed: go.context-background-in-handler allows a fresh context after <-ctx.Done(), as a graceful shutdown needs; go.http-without-timeout allows a client with its own Transport, and DefaultClient or a client without Timeout in a function bounded by a context.

## v1.1.0 (2026-11-03)

Uploads tell urfluency.com how much logic your code holds, and the official build gains urFluency's private engine.

- New: The official build, the one Homebrew installs, runs urFluency's private engine beside the open rules. It reads files only, like the rest, and your code still never leaves your machine. `urfluency version` names the engine a build runs, and uploads report it.
- New: Each language's facts count its functions and their complexity on your own lines, so the official score can judge a small project by the logic it holds rather than its line count. Nothing about your code beyond those counts is sent.
- Improved: `urfluency check` names the files it could not read, outside tests, since any of them keeps it from saying nothing was found; `--json` lists them as `unread`.

## v1.0.3 (2026-11-02)

Fewer false alarms from `urfluency check`, tested against 44 well-known open-source projects.

- Fixed: A Firebase web API key in an env file or Firebase App Hosting's `apphosting.yaml`, and an Algolia search key beside its app ID and index name, are not reported as secrets. Both ship to every browser by design.
- Fixed: A regular expression's `exec()` or a model's `eval()` beside a network request is not reported as fetching and running code.
- Fixed: Text that names `.npmrc`, `.netrc`, or `.pypirc` is not reported as reading them; code that builds a path to them in the home folder still is.
- Fixed: Install hooks that run only the project's own dependencies or common build tools, such as `husky`, `prisma generate`, or `npm run build` to `tsc`, are notes rather than reasons to review. A hook that runs a file from the repository, or downloads anything, is reported as before.
- Fixed: Copying the environment for a subprocess, as `os.environ.copy()` does, is not reported; serializing all of it still is.
- Fixed: Findings in tests and example code, such as a scanner's attack strings kept as test data or a demo's session secret, are listed as notes and do not change the verdict, and an oversized test fixture does not make a scan incomplete.
- Fixed: Example URLs such as `scheme://[user:passwd@]host`, placeholder values such as `API_KEY_UNUSED`, base64 images and fonts, and passwords in Docker Compose files are not reasons to review.

## v1.0.2 (2026-11-02)

- Fixed: Projects without Git that hold no code, only files such as a Dockerfile, are counted in an upload's facts, with their tools, so the official score counts them as the local estimate does.

## v1.0.1 (2026-11-02)

Official scores, and a new home and license. Uploads need this version or later.

- New: Uploads carry the counts behind your ratings, and urfluency.com scores them with its official model. Your profile and badges show the official score; when the model improves, your profile is rescored without uploading again.
- New: The CLI's own scores are labelled a local estimate. Its open model may differ from the official one by a few points, and sometimes by a level.
- Improved: The CLI now lives in the urfluency-cli repository on GitHub, under the Functional Source License (FSL-1.1-MIT): use, change, and share it for anything but a competing product, and each version becomes MIT two years after its release. Versions before 1.0.0 stay MIT.
- Improved: Earlier versions can no longer upload. Upgrade with `brew upgrade urfluency`.

## v0.4.1 (2026-11-02)

Connections show which machine they came from.

- New: `urfluency login` sends this machine's name, so your account can tell your connections apart.
- New: Set `URFLUENCY_DEVICE_NAME` to choose the name, or set it empty to send none.

## v0.4.0 (2026-11-01)

A hardening release: a stricter safety check, fewer false findings, and Go 1.27.3.

- Security: The safety check reads install files first, every install hook, encoded scripts, HTML, and dependency folders committed to a repository, and closes four ways to hide a payload from its line rules.
- Security: A safety check that cannot read a folder or does not finish reports an error, never a clean result.
- Security: Clones stop once their download or file count passes a limit, and repository URLs with escaped characters are refused.
- Security: The CLI never follows a redirect to another site with your token, and refuses a login without an expiry.
- Security: Uploads are checked for identifying data in keys and version fields.
- Security: Text from scanned repositories is printed with control characters escaped.
- Security: Scans never read protected files such as certificates, however their names are capitalized.
- Improved: Each file is analyzed on its own within a time budget, so one hard file cannot stall a scan.
- Improved: Secret detection catches prefixed names and unquoted config values.
- Improved: Quality gates are scored against the gates that apply to each project.
- Improved: `vulns` asks before downloading a database, and never reads one from the current folder.
- Improved: Report format 0.5 and rule catalog 0.13.
- Improved: Built with Go 1.27.3. Release builds record their build image and carry provenance attestations.
- Fixed: Misreadings in the C++, Rust, Java, Go, C#, Shell, PowerShell, and Python analyzers, and a crash on `exec.CommandContext()` with no arguments.
- Fixed: Python local versions match vulnerability ranges, and suggested upgrades are compared the way each registry orders versions.

## v0.3.4 (2026-10-31)

- New: The report shows how much code you wrote each month, yours and AI-assisted.

## v0.3.3 (2026-10-31)

- New: `urfluency status` shows whether you are logged in, when the login expires, and your plan.
- Improved: A clear message when you reach your upload limit, and a note about Pro after an upload.
- Fixed: The safety check no longer reports rule patterns and test data as findings.

## v0.3.2 (2026-10-31)

- Fixed: Each persona role's code rating is named `code_rating` in the JSON report.

## v0.3.1 (2026-10-30)

- Improved: Persona roles weigh code quality and how recent the work is, rank by breadth, show a timeline for each role, and name work that spans the stack.

## v0.3.0 (2026-10-30)

Personas, platform experience, PHP and Ruby, and vulnerable dependencies.

- New: A persona built from your ratings: the kinds of roles your work fits.
- New: Platform experience, rated from SDK imports and deploy files.
- New: PHP and Ruby ratings.
- New: `scan` and `check` look up your locked dependency versions in OSV, online or offline, and flag PHP versions affected by PHP2Shell.
- New: Next steps that would raise each rating, with the rating they predict.
- Security: The safety check finds PHP and Ruby web shells, decoded evals, and install hooks.
- Fixed: Offline vulnerability matching, lockfile size limits, and the checks for SQL arguments and `YAML.load`.

## v0.2.15 (2026-10-30)

- Improved: The safety check uses every CPU core.

## v0.2.14 (2026-10-30)

- Improved: No change to how the CLI works. Releases are now made by one workflow from `main`.

## v0.2.13 (2026-10-30)

- Improved: Faster scans: files are read through one `git cat-file` process instead of one `git show` per file.

## v0.2.12 (2026-10-30)

- Improved: Big shallow clones are rated faster.
- Improved: `dismiss` help says where to find a finding's rule id: `scan --json --locations`.

## v0.2.11 (2026-10-29)

- Security: Private repositories are cloned with the access token passed through Git's environment.

## v0.2.10 (2026-10-29)

- Improved: Parsing each file is limited to 2 seconds.

## v0.2.9 (2026-10-29)

- Security: Memory-safety fixes in the Swift parser, taken from upstream.

## v0.2.8 (2026-10-29)

- New: Shell (Bash) and PowerShell ratings.
- Improved: A finding names the framework its rule checks.
- Security: Stricter clones, with a size check before checkout, and each parse bounded by time and nesting depth.

## v0.2.7 (2026-10-29)

- New: Detects more frameworks and tools.

## v0.2.6 (2026-10-29)

- New: `--no-git` for `scan` and `upload` reads repositories as plain folders.
- Improved: Grouped help, help for each command, and short usage errors.
- Fixed: Secrets count only while they are still in the working copy.

## v0.2.5 (2026-10-29)

- Fixed: A lowercase word is no longer reported as a hard-coded secret.

## v0.2.4 (2026-10-29)

- Fixed: `dismiss` accepts `--reason` and `--undo` after its arguments.

## v0.2.3 (2026-10-29)

- New: `dismiss` hides findings that are not real problems.
- Fixed: AWS's documented example keys are not reported as secrets.

## v0.2.2 (2026-10-29)

- Improved: Generated scaffolding is skipped, small samples are capped at Beginner, and `upload` explains what it sends.

## v0.2.1 (2026-10-28)

- New: `attest` connects a repository with a link code, no GitHub App needed.

## v0.2.0 (2026-10-28)

Ratings for whole repositories.

- New: Rate a whole repository for badges, with a GitHub Action for private repositories.
- Security: Clones are tested against hostile repositories, and hosted scans keep nothing.

## v0.1.9 (2026-10-28)

- New: `urfluency check`, a safety check for a repository before you run it.

## v0.1.8 (2026-10-28)

- New: `login`, `upload`, and `logout`, to share your ratings on urfluency.com.

## v0.1.7 (2026-10-28)

- Improved: Design areas are scaled by how widely you use them, and Pub/Sub is found without client imports.

## v0.1.6 (2026-10-28)

- Improved: All your work is scored as one combined result.

## v0.1.5 (2026-10-27)

Eight more languages and a strengths-first summary.

- New: C, C++, C#, Java, Kotlin, Rust, Swift, and Dart ratings.
- New: A strengths-first summary with a rating for every area.
- Fixed: Firebase web config API keys are not reported as secrets.

## v0.1.4 (2026-10-27)

- New: A proficiency score for each language, from the idioms you use and the findings in your code.
- Improved: Only supported languages are read by default.

## v0.1.3 (2026-10-27)

- New: `urfluency init` confirms and saves the addresses you commit with.
- Improved: Finds your commits without a list of email addresses, and leaves out third-party and build files.

## v0.1.2 (2026-10-27)

- New: Scans project folders that have no Git history.
- Fixed: Blame reads only the files you touched, and GitHub noreply addresses match.

## v0.1.1 (2026-10-27)

- Improved: Shows scan progress, and large folders no longer stall a scan.

## v0.1.0 (2026-10-27)

First release.

- New: `urfluency scan` rates your Go, Python, TypeScript, and JavaScript from your own commits, on your machine.
- New: Security findings, framework rules, cognitive complexity, and durability: how much of your code needed a fix soon after it was written.
- New: How AI-assisted work holds up, and how you brief agents, from local agent sessions. Counts only.
- New: Testing, CI, and quality-gate habits.
- New: `urfluency doctor` checks the tools the CLI uses, without installing anything.
- New: Install with Homebrew.

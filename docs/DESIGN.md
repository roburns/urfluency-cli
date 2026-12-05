# urFluency design

Status: living design record, started 2026-10-26 and kept current (last updated
2026-10-30). Sections marked decided or built carry their dates. Product name **urFluency**; lowercase `urfluency` for the
CLI, Go module (`github.com/roburns/urfluency-cli`), and URLs. Domain: urfluency.com.

## Purpose

urFluency is a free tool that helps engineers see how their code and prompting
practices are developing, and helps anyone check whether a public repository is
safe to run.

1. **Personal metrics.** A local CLI analyzes the user's own commits and agent
   sessions and uploads aggregate metrics. The web app shows strengths and
   weaknesses with explanations and specific points of focus.
2. **Repository badges.** Repository owners connect a repo to get badges for its
   README.
3. **Repository safety scans.** Anyone submits a public Git URL and receives a
   report of malicious or privacy-invasive indicators, aimed at the growing number of
   AI-generated ("vibecoded") projects being shared.
4. **Public API.** Engineers embed their metrics in portfolio sites; repositories
   embed badges.

## Principles

- **Only scores are stored.** Nothing about an analyzed repository is kept: no
  source code, repository names, URLs, file paths, commit hashes, findings with
  locations, or secrets. The CLI uploads aggregate scores and rule counts combined
  across all scanned repositories. Ad-hoc safety scans keep nothing after the report
  is delivered. The one exception is a repository its owner connects for badges,
  which stores `owner/repo` and its scores, because a badge must be looked up by
  name. Career drafts store nothing: the pack and the draft exist on the server
  only while the draft is written.
- **Code and prompts never leave the machine.** Analysis runs locally. Optional
  model-assisted reviews call only a model runtime on the same machine (such as
  Ollama or LM Studio); hosted model providers are never used, so urFluency is safe
  to run on a work laptop. The one exception is opt-in and Pro only: `urfluency
  career draft` sends an evidence pack the user approved (redacted, with no code,
  paths, repository names, or URLs) through urFluency to Vertex AI, and with
  drafting on the map step sends redacted commit subjects the same way (see
  Career profile).
- **AI fluency is a skill, not a penalty.** Coding agents are part of how most
  engineers now work. urFluency never counts agent use against anyone; it measures
  whether agent-assisted work meets the engineer's own bar, so it can show that the
  work is not slop.
- **Trends, not rankings.** Metrics describe one person's trajectory. There are no
  leaderboards and no cross-person comparisons.
- **Honest provenance.** Every number shows its trust tier, period, sample size, and
  method version.
- **Never read secret stores.** Files that hold secrets by design (`.env` files,
  keys and certificates, credential configs, Terraform state and variables, and
  directories such as `secrets/` or `.ssh/`) are excluded before any Git command
  reads them, in the CLI and the scanner alike.
- **Explain, don't grade.** Each weakness links to what was detected, why it
  matters, and what to practice. Each strength says what evidence supports it.
- **Opt-in visibility.** Everything is private by default; users publish per metric
  and per language.

## Architecture

```
┌────────── user machine ──────────┐        ┌──────────── urfluency.com ────────────┐
│ urfluency CLI                    │        │ API (Go)                              │
│  ├ login (browser, bound key)    │ HTTPS  │  ├ auth: Firebase, upload tokens      │
│  ├ analyzers (local)             │──────► │  ├ metrics ingest + scoring           │
│  │  ├ code: per-language rules   │ metrics│  ├ public profile + badge endpoints   │
│  │  └ sessions: agent logs       │  only  │  └ repo connections (GitHub App)      │
│  └ upload (aggregates)           │        │ Web app: login, dashboard, settings   │
└──────────────────────────────────┘        │ Scan workers (isolated)               │
                                            │  └ safety scanner for public Git URLs │
┌────────── repository CI ─────────┐ OIDC   │ Firestore · Cloud Run · API Gateway   │
│ urfluency Action (attest)        │──────► │                                       │
└──────────────────────────────────┘        └───────────────────────────────────────┘
```

Stack (decided 2026-10-27, built in `urfluency-app`): Go for the CLI, API,
analyzers, and scan jobs; a Next.js site on Firebase App Hosting; the API on Cloud
Run behind API Gateway, with Cloud Armor rate limits at the edge; Firestore;
Firebase Authentication; hosted scans as Cloud Run jobs; Terraform for every
resource. `urfluency-app/ARCHITECTURE.md` describes how it is operated.

## Repositories and distribution

Decided 2026-10-27: split by what runs on the user's machine versus what is
operated, not by CLI versus website.

| Repository | Visibility | Contents |
| --- | --- | --- |
| `roburns/urfluency-cli` | Public, open source | The CLI; the analyzers and the baseline rules; the extension point (`analysis.RegisterExtension`); the upload format (the CLI-to-API contract); the scoring formula that turns rule counts into bands; and the safety scanner's detection engine. Building `cmd/urfluency` gives the community engine |
| `roburns/urfluency-engine` | Private | The private engine: rules registered as extensions, the per-language benchmarks and parity tooling, and the official CLI build, which Homebrew installs; the hosted scanner and the API import it too |
| `roburns/urfluency-app` | Private | The website and dashboard, API and accounts, badge serving, the hosted scan service (job queue, isolated workers, rate limits, abuse controls), and infrastructure and deployment configuration |
| `roburns/homebrew-tap` | Public | The Homebrew formula |

- **Why.** What leaves an engineer's laptop can always be audited: the upload code
  is public, an upload holds counts and never code, and `upload --dry-run` prints
  it. The private engine only reads files and adds findings to those counts, so
  rules that took benchmarks to get right are not handed to competitors. Scanner
  rules are public, as in Semgrep and OSV; how scanning is operated stays private.
  Keeping the scoring formula public follows the honest-provenance principle.
- **Shared code.** `urfluency-app` imports the public module at a pinned version, so
  the hosted scanner and the CLI run identical detection. The shared packages are public
  packages under `pkg/` (`rules`, `analysis`, `analyzers/*`, `parsing`, `gitdata`, and
  `gates`), moved out of `internal/` on 2026-10-27, and `upload`, the upload
  contract (2026-10-27); then `score`, which rates a whole repository for its
  badges, and `safety`, the scanner engine (2026-10-28).
  Sessions, reports, and the CLI stay internal.
- **Local safety checks.** Because the scanner engine is public, the CLI can check a
  repository locally: `urfluency check <git-url>` clones into a temporary directory and
  scans without executing anything.
- **Homebrew.** `brew install roburns/tap/urfluency` installs a prebuilt binary.
  Tagging a version runs a release workflow that builds on macOS (Intel natively,
  Apple Silicon cross-compiled on the same runner with Apple's clang) and Linux
  (x86-64 and ARM, natively), because tree-sitter uses cgo;
  publishes tarballs with SHA-256 checksums to a GitHub Release; and updates the
  formula, which declares `depends_on "git"`. A separate tap repository keeps the
  install to one command and the tap tiny, and keeps release bot commits out of the
  main history; once urFluency meets homebrew-core's bar (stable releases and enough
  adoption), the formula moves there and installs as `brew install urfluency`. Direct tarball downloads cover other
  setups; winget or Scoop can follow for Windows. The workflow, build script, and
  formula template are built (2026-10-27): macOS binaries target macOS 13 and later,
  Linux binaries are statically linked so they run on any distribution, and the
  formula renderer fails rather than publish a missing checksum. urFluency itself never installs
  dependencies: `urfluency doctor` checks them by capability and prints the official
  install command for anything missing.
- **License:** FSL-1.1-MIT, copyright Robert Burns (RB Creations), from v1.0.0
  (decided 2026-11-02); versions before 1.0.0 were MIT. All dependencies are
  MIT, ISC, or BSD licensed.
- **History audit** (2026-10-27): all 290 file versions and 70 commits were checked
  for credentials, personal addresses, local paths, and private project names; none
  were found.
- **Public.** The release workflow updates the tap with a
  fine-grained token that can write to the tap repository only. Releases start from
  Actions → Release → Run workflow with a version, which refuses to release unless
  CI passed on `main`'s latest commit; release tags cannot be moved or deleted.

## Metrics

Six categories. Each is computed per language where it applies, over a rolling
window (for example 90 days), and reports a band, a trend, evidence counts, and
confidence.

| Category | What it measures | Main signals | Confidence |
| --- | --- | --- | --- |
| **Clean code** | Readable, maintainable changes | Duplicated or near-duplicate code introduced; function length and complexity; dead code; discarded errors; naming drift from the repo's own conventions | Medium-high (static) |
| **Architecture** | Sound structure in the user's changes | Dependency-direction and layering violations introduced; global or shared mutable state; abstractions added without variation; source-specific branching repeated across functions | Medium (static rules plus optional model review) |
| **Type safety** | Reliable data contracts | Unchecked casts and assertions; untyped maps and `any` at boundaries; ignored decode errors; missing boundary validation | High for typed languages |
| **Language proficiency** | Correct use of each language's semantics and idioms | Language-semantic pitfalls per 1,000 changed lines (for Go: `switch` fall-through assumptions, reused decode targets, `WaitGroup` miscounts, assertions on nil interfaces); lint findings on changed lines; idiom adoption, adjusted for when features became available | High for detected pitfalls |
| **Security** | Safe handling of credentials and untrusted input | Leaked credentials (keys, tokens, private keys, hard-coded passwords) on the user's lines; injection-prone code (SQL built from strings, shell commands from input, `eval`, unsafe deserialization); disabled TLS verification; framework misconfiguration such as Django `DEBUG = True` or `csrf_exempt` | High for credentials and explicit patterns; values are never shown, stored, or uploaded |
| **AI engineering** | Turning coding agents into code that holds up | Quality of AI-assisted lines against the engineer's own hand-written baseline; agent changes verified by tests or checks; review engagement (agent edits rejected or reworked before commit); durability (later fix commits on AI-assisted versus other lines); tasks that needed a correction. See [AI engineering](#ai-engineering-proving-it-is-not-slop) | Medium; validated per signal like prompting rules |

### AI engineering: proving it is not slop

"Slop" is code shipped because an agent produced it, not because anyone made sure
it works and fits. The AI engineering category answers one question with evidence:
does this engineer's agent-assisted work hold up as well as their own? It replaces
the earlier "prompting standards" category, whose prompt-text signals did not
predict outcomes (see [Prompting validation](#prompting-validation)).

| Signal | Strength when | Weakness when |
| --- | --- | --- |
| Quality parity | Findings per 1,000 AI-assisted lines are at or below the engineer's hand-written rate | AI-assisted lines carry clearly more findings, named by rule ("agent TypeScript adds 4x your rate of `as unknown as`") |
| Verified changes | Agent edits are followed by tests, linters, builds, or type checks in the task | Agent edits ship with nothing run |
| Review engagement | The engineer rejects or reworks agent edits before committing | Every agent edit is accepted unchanged across large commits |
| Durability | AI-assisted lines need no more later fix commits than hand-written ones | AI-assisted lines are fixed or reverted soon after |
| Corrections | Tasks rarely need "no, that's not it" | Many tasks need corrections |

The AI-assisted share itself is never scored: a high share with strong parity,
verification, and durability is the best result in the category. Reports lead with
what the engineer does well with agents, then what to tighten. Each signal passes
the same validation as other prompting rules before it is shown.

### Strengths, weaknesses, and focus points

Every detector belongs to a versioned **rule catalog** entry:

```yaml
id: go.decode-target-reuse
category: language-proficiency
language: go
title: Reusing one variable for every json.Unmarshal
why: Fields missing from later documents keep earlier values, and appended records share slices and maps.
focus: Declare the decode target inside the loop, or decode with DataTo into a fresh value.
learn: https://urfluency.com/rules/go.decode-target-reuse
```

- **Weaknesses** are the rules with the highest incidence per volume of change,
  shown with the rule's explanation, occurrence count, trend, and focus advice.
  No code is shown; occurrences are counts only.
- **Strengths** are categories with low incidence on substantial volume, plus
  positive idiom signals (for example consistent error wrapping), with the evidence
  behind them.
- **Points of focus** are the top three rules to practice, chosen by frequency and
  impact.

### Scores

Each language with at least 300 owned lines gets a **proficiency score** (0–100)
and a **level**, built from two kinds of evidence read from the syntax of the
user's own lines:

- **Idiom range** (positive): the share of the language's idiom catalog the user
  demonstrates, such as error wrapping with `%w` and table-driven tests in Go,
  dataclasses and generators in Python, or type guards and utility types in
  TypeScript. An idiom counts with at least 3 uses across at least 2 files, so one
  copied snippet does not. Idioms are rules in the `idiom` category, reported by
  the analyzers as positive findings and kept only on owned lines, like problems.
- **Category scores** (problems): for security, type safety, clean code, and
  language proficiency, `100 / (1 + rate / k)` where `rate` is findings per 1,000
  owned lines and `k` is the rate that scores 50: 0.5 for security, 10 for the
  others. Each category shows a band: **Strong** (85+), **Solid** (70+),
  **Developing** (50+), **Focus area**.

The score is `0.35 × range + 0.65 × mean(category scores)`, capped at the weakest
category plus 30, so a strong category cannot hide a weak one (the reasoning of
clean-agent-code's AUDIT.md). Levels, shared by every rating in the report:
**Expert** 85+, **Advanced** 70+, **Intermediate** 40+, **Beginner** below.
Confidence comes from volume: high from 10,000 owned lines, medium from 2,000, low
below. Below 2,000 owned lines a language is capped at Beginner (score 39),
however clean: a small sample, often templates or tutorials, reads cleaner than
a body of work (decided 2026-10-28).

Generated project scaffolding is left out like vendored code, since Git credits it
to whoever committed it: in a Flutter app, the android, ios, linux, macos,
windows, and web host projects (kept for plugin packages, whose native code is
their own) and the unchanged starter `lib/main.dart` and `test/widget_test.dart`;
in a Capacitor project, android and ios; and generated plugin registrants.

The model is versioned (`proficiency.model`, now `local-0.4-uncalibrated`; 0.2 moved to
the four levels above, 0.3 added the Beginner cap, 0.4 weighs findings and
idioms by rule era, below). Its weights
and `k` values are reasoned starting points. Before scores are uploaded or shown
publicly they are calibrated against outcomes: per language, scores should
predict durability (how often the user's lines later need fixes), and once uploads
exist, the level bands are set from the distribution across users. Each change to
the model changes its version, and trends compare only results with the same
version.

### Era-aware findings (built 2026-11-06)

A rule written today judges code by today's standards. Code written before a
practice existed, or while it was still optional, is marked down for not
following it: Python from 2016 for missing type annotations, Go from 2019 for
not using generics, pandas code from 2021 for methods 2.0 later removed. The
score then measures when the code was written as much as how well. Raised on
2026-11-06 from the author's own Python: 81,666 owned lines scored 64
all-time and 68 for the last year.

**Rule eras.** A rule can carry an era, two years in the catalog:
`Introduced`, when following the practice became possible, and `Established`,
when it became the expected norm. Most rules carry none, because what they
flag was never good practice: a handler that only re-raises, a bare `except`,
a mutable default argument, a dataclass without fields. PEP 557 (2017) made
static type checkers a main design goal of dataclasses, but through fields,
which it defines as annotated class variables; it ignores the annotations at
runtime and says nothing of speed. A dataclass with no annotated fields and
its own `__init__` gives a checker nothing to check and the decorator nothing
to generate, in 2018 as now. An era is given only with
a cited source, such as the release that added the feature or the one that
removed an API, and changes the catalog version.

**Weighting.** Blame already gives each owned line its commit; the line's year
is that commit's author time. A finding counts toward its category with weight
0 on lines from before `Introduced` (following the practice was not possible),
0.5 from `Introduced` until `Established` (possible but optional), and 1 after.
Category rates still divide by all owned lines. The idiom range treats idioms
the same way: an idiom's weight in the denominator is the share of the
language's owned lines written after its `Introduced` year, so code from
before f-strings is not marked down for not using them, while a demonstrated
idiom always counts in full. Lines without a date, in folders without Git and
lines left unblamed, weigh 1, as now.

**Backdating.** Author time is set by whoever commits, so relief must not be
free to claim. A commit is untrusted, and all its lines weigh 1, when its
time is in the future or before 2005, or when a line it owns uses an idiom or
syntax from after the commit's year (an f-string dated 2015). Reports count
the findings that era weighting reduced, so the relief is visible on the
profile as well as locally.

**Reports and uploads.** Each weakness shows its legacy count beside its
total ("798 (9.77 per 1,000 lines); 412 written before it was standard in
2020, counted for less"), and the JSON adds `legacy` per weakness. Findings are still
listed, because old code is still worth modernizing; only the score changes.
Facts gain, per language, `owned_lines_by_year` and `findings_by_rule_year`
(year to count, aggregated across repositories like every other count, so
nothing identifies a repository). The official model applies its own eras to
these and can refine them without a CLI release. Uploads from CLIs without
the fields are scored without relief. The local model becomes `local-0.4`,
the official `official-5`.

**Initial eras.** Python first, then each language audited the same way:

| Rule | Introduced | Established | Source |
| --- | --- | --- | --- |
| `py.unannotated-public-function`, `py.idiom.type-hints`, `py.type-ignore` | 2015 | 2020 | PEP 484 in Python 3.5; Python 2, which cannot parse annotations, reached end of life in January 2020 |
| `py.idiom.f-string` | 2017 | 2019 | PEP 498 in Python 3.6 (December 2016) |
| `py.idiom.structured-data` | 2018 | 2020 | PEP 557 dataclasses in Python 3.7 |
| `py.idiom.async` | 2015 | 2018 | PEP 492 in Python 3.5; asyncio no longer provisional from 3.6 |
| `py.idiom.pathlib` | 2014 | 2019 | Python 3.4; `os.PathLike` support across the standard library in 3.6 |
| `py.idiom.protocol` | 2019 | 2021 | PEP 544 in Python 3.8 |
| `py.pandas-removed-api` | 2022 | 2023 | `DataFrame.append` deprecated in pandas 1.4 and `iteritems` in 1.5 (2022); removed in 2.0 (April 2023) |
| `go.idiom.error-wrapping`, `go.idiom.error-inspection` | 2019 | 2020 | Go 1.13 |
| `go.idiom.generics` | 2022 | 2023 | Go 1.18 |

**Limits.** Blame dates a line by its last change, so a reformat moves old
lines to the reformat's year and removes their relief; repositories that list
such commits in `.git-blame-ignore-revs` get them skipped, as `git blame
--ignore-revs-file` does. Years are coarse: a line from the month a feature
shipped counts as if from all of that year.

### Levels from evidence (drafted, not built)

Two rules mislabelled small, capable code; raised on 2026-11-06 from the
author's KeyMapper, a 249-line dict subclass on PyPI that the repository
checker rated 36, Beginner. Agreed the same day:

**A score measures quality; a level states what the code proves its author
knows.** Until now the level was the score's band, so code overriding
`__getitem__`, `__setattr__`, and `__getattr__` read "Beginner", a word for
someone still learning the language, because 22 findings sat in 249 lines.
Those findings were advanced features used imperfectly, not basic
mistakes. Each level is now defined by evidence the engine can see:

| Level | Meaning | Evidence |
| --- | --- | --- |
| Beginner | still learning the language's core rules | fundamental mistakes at a meaningful rate |
| Intermediate | knows the core; writes working, conventional code | no fundamental pattern; the default for competent code |
| Advanced | uses the language's richer tools, correctly | an advanced idiom or construct and another of intermediate tier or above, with few mistakes at advanced tier |
| Expert | commands the language's advanced parts, cleanly | three distinct advanced idioms or constructs, almost no mistakes at advanced tier, and a score of 85 or more |

- **Rule tiers.** A *fundamental* mistake shows a misunderstanding of how
  the language works, not style or design: in Python, a method tested
  without being called, a coroutine called without `await`, `is` with a
  literal, `== None`, mutable default arguments, a list changed while it is
  looped over, closures in a loop that all see its last value, a local name
  that hides a global, a built-in name reused, a condition that is always
  true (`x == "a" or "b"`), code after `return`, duplicate branches,
  `return` in `finally`, bare `except`, swallowed exceptions. A *practice*
  rule, the default, is a habit or judgment (an `except` that only
  re-raises, missing annotations, complexity, a file opened without `with`,
  security). An *advanced* rule is a mistake possible only with an advanced
  feature (a `__getattr__` that never raises `AttributeError`, a dataclass
  with no fields, a blocking call in `async`).
- **Capability.** Idioms are tiered *basic*, *intermediate*, or *advanced*,
  and a new positive category, `construct`, records advanced constructs that
  are not idioms (in Python: defining protocol methods such as `__getitem__`
  or `__enter__`, defining decorators, descriptors and metaclasses, and
  generic types with `TypeVar`, `Generic`, `ParamSpec`, `@overload`, or type
  parameters). Constructs stay out of the idiom range. A practice a
  framework asks for shows familiarity, not command: `async def`, which
  FastAPI and discord.py require, is intermediate, and `Annotated` is not
  counted.
- **Beginner** needs fundamental findings, era-weighted, at 10 per 1,000
  lines (the rate at which a category scores 50), or 3 distinct fundamental
  rules at 3 per 1,000 or more, so one slip in a short file does not decide
  it and three kinds once each in half a million lines (black, SQLAlchemy)
  do not either. Fundamental rules skip test files, where odd code is often
  deliberate, and each must find nothing on the corpus's `top` projects.

**Volume weighs the score (2026-11-08, local-0.6 and official-7).** The
ceiling of official-3, which held a score below what a project's amount of
logic supported, stays removed. But treating 1,700 lines and 66,000 lines of
the same quality as the same rating overstated small samples: one owner's
PowerShell and Python both rated 64 on those amounts. A language's score is
now weighed by its owned lines L:

    score' = 50 + (score − 50) × L / (L + 1,000)
           + 4 × min(1, log2(1 + L/1,000) / log2(101))

Little code is little evidence, so its score moves toward a neutral 50, in
either direction and in proportion: at 1,000 lines a score counts half. And
sustained use adds up to 4 points, growing with the logarithm of the lines and
full at 100,000. The example above rates 60 and 67. Expert's score of 85 now
needs a few thousand lines of strong code. Confidence keeps official-3's
measure (low below 320 units of functions and branches, high from five times
that, or 2,000 and 10,000 lines without them). Before release, the level
harness below is rerun.

**Idioms by function, not only by file.** An idiom or construct counts with
3 uses across 2 files, or across 2 functions. Analyzers already report each
function's start line (all but shell); the engine assigns each use to the
nearest function starting at or before it in the same file, a use before
the first function to the file itself. Facts gain `functions` per idiom.

**The local model catches up.** local-0.5 drops its 300-line minimum and
2,000-line Beginner cap and uses these levels; the official model becomes
official-6. Facts from older CLIs carry no idiom functions and are scored
by files as before.

**Accuracy is measured.** The engine's regression corpus labels 259 public
repositories `top` (well-known projects) or `learner` (beginner and average
ones). A level harness scans each language's part with an official build:
`top` code should rate Advanced or Expert, `learner` code Beginner or
Intermediate, and each model change reports how often it does.

Python comes first; each other language is audited the same way (tiers,
constructs, fundamental rules, the harness) before the engine is released.
Python on 2026-11-06: 44 of 45 corpus repositories agree (14 of 15 `top`,
30 of 30 `learner`). The one disagreement, the FastAPI full-stack template,
is deliberately simple CRUD code, whose Intermediate the model keeps rather
than be tuned to a label. The 12 new fundamental rules found nothing on
`top` code after narrowing and 4 real mistakes in `learner` code.

Every language was audited the same day. Each repository is judged in its
main language, from 200 lines:

| Language | Agree | Language | Agree |
| --- | --- | --- | --- |
| Python | 34 of 34 | C# | 23 of 23 |
| Go | 23 of 24 | Java | 19 of 20 |
| PHP | 21 of 23 | Ruby | 22 of 25 |
| Kotlin | 18 of 20 | JavaScript | 11 of 14 |
| TypeScript | 10 of 13 | C | 8 of 9 |
| C++ | 6 of 7 | Rust, Swift, Dart, Shell, PowerShell | all |

The disagreements are simple, well-known samples rated Intermediate (the
Laravel skeleton, spring-petclinic, Android's sunflower, Express
boilerplates, commander.js) and learner projects whose code shows advanced
command (reflection in a Go API, metaprogramming in a Rails blog).
Constructs were added where expert code showed command the idioms missed:
Go channels, sync and atomics, iterators, and reflection; JavaScript's
object model, generators, Proxy and Reflect; TypeScript's type-level
programming; Ruby's metaprogramming; Shell's parameter expansion; PHP's
traits, generators, and magic methods; C's function pointers, variadic
functions, and memory layout; Java's generics, concurrency, reflection, and
annotation types.

A fundamental rule must not fire on deliberate expert code, so the audit
moved to practice what the `top` projects use on purpose: Python's bare
except, swallowed exceptions, and mutable defaults; JavaScript's loose
equality and empty catch; Go's empty switch case; Python's loop else.
Beginner rests on fundamental rules: Python 14, Go 8, JavaScript 7,
TypeScript 6, PHP 6, C# 5, Ruby 5, C and C++ 4, Kotlin 3, and Java 1. The
rules shared across C#, PHP, C, Ruby, and Kotlin (code after leaving a
block, a repeated condition, assignment to itself, comparison with NaN,
and a literal assigned as a condition) are described once, per grammar,
in the engine's fundamental package; C# adds throw e resetting the stack
trace, and PHP a loose test of strpos. Each was narrowed until it found
nothing on the corpus's `top` projects: labels, case labels, and
preprocessor lines make code reachable again, a defensive break after
return is a habit, a Ruby rescue runs after return, and Kotlin's grammar
splits multi-line if expressions, so Kotlin is not checked for
unreachable code. Rust, Swift, Dart, Shell, and PowerShell have no
fundamental rules yet, so their code is never rated Beginner. Narrow rules
make Beginner rare: on the corpus, average learner code reads
Intermediate, as it should, and Beginner marks code with clear basic
mistakes.

### Summary and experience ratings

The final result is `combined`: all work with and without Git, merged at the
analysis level and scored as one, so a language is rated on every line of it
rather than averaged from its parts. It records how much is traced to the user's
commits (`verified_share`). The Git sections (`languages`, `tools`, `design`) and
`unversioned` are its traceable parts: they keep locations and show what was
verified and what was declared. An upload is built from `combined`.

`combined.written` counts the code lines the user's commits added, by UTC month,
language, and tool, split by whether the commit names a coding tool in a
`Co-authored-by` trailer. Owned lines are what survives at HEAD; written lines
are what was added when, so a month keeps its count after the code is rewritten.
It comes from Git history only, counts files the scan keeps as the user's code
(or that are gone from HEAD), and is never scored. The service keeps it off
public profiles.

The summary (`summary` in JSON) is built from `combined` and the rest of the
report, so it adds no data. It orders evidence the way a reviewer would read it:
strengths first, then design trends and communication, then what holds the
ratings down, a ratings table, and caveats. The text report prints the headline
first and the full summary last, where a terminal leaves it; design tables in the
parts show counts only, so a part never reads as a rating.

- **Languages** keep their proficiency score from `combined`, with the evidence
  showing lines with and without Git. The overall rating is the mean of language
  scores weighted by lines.
- **Frameworks, tools, design areas, and platforms** get an *experience* rating:
  `60 × min(1, log2(1 + repos) / log2(1 + R)) + 40 × min(1, log2(1 + files) / log2(1 + F))`,
  with R = 10 and F = 200 for frameworks and tools. Design areas pool many
  libraries and differ in how their code spreads: broad areas (cloud, APIs,
  data, front ends, mobile) use R = 25 and F = 500; narrow ones whose code sits
  in a few modules per service (messaging, auth, observability, command-line
  tools, AI) use R = 15 and F = 100; the rest, and platforms, use R = 15 and F = 200. The logarithm makes the first projects
  count most, and repositories weigh more than files because one large project
  can reflect a team's choices. Confidence: high from five repositories, medium
  from two. Package managers are listed but not rated: a manifest shows a
  language, not a skill.
- **Ways of working**: commit messages
  (`0.4 × descriptive + 0.2 × short subject + 0.4 × min(1, explained in body / 0.3)`,
  from 20 commits), testing (share of larger code changes with tests, where half
  rates 100, from 10 changes), and quality gates (the mean share of mandatory
  gates the CI the user wrote runs).
- **Prompting** (with `--sessions`): the mean share of tasks that met each graded
  rule with at least five applicable tasks.

**Design areas** come from imports in files with owned lines. Each analyzer's
language has an import pattern (Go uses its parser), and a table maps import
prefixes to an area and a library name, such as `google.cloud`, `@google-cloud/`
or `cloud.google.com/go` to cloud/gcp, or `requests`, `axios`, and `okhttp3` to
integrations/http-client. A bare name matches the import or its subpackages, never
a domain, so `github` (PyGithub) does not match `github.com/...`. Relative imports
are the user's own code and are ignored. Some work shows without a client
import, so a few content patterns also count: Pub/Sub-triggered functions
(`functions.pubsub.topic`, `onMessagePublished`; scheduled functions are cron, not
messaging), push-subscription handlers that read `message.data`, and CloudEvent
handlers (`@functions_framework.cloud_event`, `functions.CloudEvent`). Infrastructure also counts the user's
infrastructure tool files. Only area and library names and counts are kept.
Areas that appear together in at least three repositories and a tenth of those
scanned name the kind of work: cloud integration (cloud and integrations),
backend services (APIs and data), event-driven systems (messaging and cloud),
platform and infrastructure, data engineering, AI applications, machine learning,
mobile apps, web front ends, and developer tooling.

**Platforms** (AWS, Google Cloud, Azure, Firebase, Kubernetes, Cloudflare,
Vercel, Supabase, Snowflake, Databricks, Salesforce, Palantir Foundry) count two
kinds of files: owned code files whose imports match a platform's SDK prefixes,
and deploy and infrastructure files the user committed to (or, without Git,
that are present). Deploy files are matched by path alone and never opened,
such as `cloudbuild.yaml`, `samconfig.toml`, `wrangler.toml`, Bicep files,
`Chart.yaml`, `sfdx-project.json`, or `force-app/` and `transforms-*/` folders.
Terraform `.tf` files are the one file type opened, and only the type label of
each `resource`, `data`, or `provider` block is matched (`aws_s3_bucket` is
AWS; `google_firebase_*` is Firebase). Stored values are never read: `*.tfvars`
and state are protected, `.terraform/` is skipped, and Helm values, Ansible
variables, inventories and vaults, `parameters.json`, and Cloud Build
substitutions are not platform files. Only platform names and counts are kept.

**Persona** (`summary.persona`) is derived from the summary's ratings with no
new data and no AI service. Strongest: the top five ratings at 70 or above, one
per name. Each role family in `roleFamilies` (internal/report/persona.go) lists
requirements, each met by the best of several ratings (`design:api`,
`language:go`, `platform:aws`, `tool:terraform`, ...). A role fits when every
requirement is 40 or higher; it is adjacent when at least half are met and the
first, defining requirement has some evidence. Fit is the mean of the
requirements' best ratings. Experience ratings saturate for broad work, so
fitted roles are ranked by breadth: for each requirement, the most
repositories behind any alternative that meets the bar (design areas,
platforms, and tools have counts; languages do not), and the fewest across
requirements. Strength = breadth × quality × recency: quality is
0.5 + code/200, where code is the line-weighted language rating of the files
behind the role's design areas (once 300 lines are rated; otherwise the
role's language requirement, or 0.85 when there is no code, such as
Terraform); recency is 1 when the role's work was last committed within a
year, 0.75 within three, and 0.5 before. Design areas record the owned lines
per language of their files and the months those lines were committed (tool
files: the months of commits to them), so roles also show since, last, and
active months. Totals of years are never computed: history covers only
scanned repositories. Up to eight are shown. When the fits include both application
roles and infrastructure roles (platform, site reliability, cloud), the
summary says the work spans applications and the platforms under them. Gaps name the next step that raises them, when one
exists. It never states seniority, salary, or personal traits. The API strips it
from public profiles and published links unless the owner turns it on.

**Communication** (with `--sessions`) counts task prompts that explain why
(rationale), set limits (constraints), state expected behavior (criteria), name
specific code (context), or ask for checks (verification), plus how often the
user rejects or changes agent edits. Prompt text is classified in memory and only
counts are kept. These are descriptive traits: prompt-text signals did not predict
outcomes in validation (see Prompting validation), so they are not scored.

Experience is not quality. A framework rated Expert by experience says the user
built a lot with it; only language ratings judge how well. All ratings share the
model version and are uncalibrated.

### Tools and Git

Tool usage comes from paths only: a file belongs to a tool by name or extension
(`*.tf` to Terraform, `Dockerfile` to Docker, `.github/workflows/*.yml` to GitHub
Actions, and so on), and usage is the user's commits, files, lines added, and
latest commit to those files. Contents are never read for this, so files that hold
values, such as `.tfvars`, stay closed. Without Git, only files present are
counted. Git habits are shares of the user's commits: subjects of 72 characters or
fewer, descriptive subjects (three or more words, not "wip"), bodies that explain
beyond trailers, and Conventional Commits. Subjects are measured in memory and
never reported. Tools and Git are tracked, not yet scored.

Files are read only for supported languages, the CI, build, and agent instruction
files the practices need, and extensions the user includes (`--include-ext`, or
saved by `init`). The secrets scanner runs on the same files, so secrets in
excluded config files are not caught; this is the user's choice to widen.
A Google API key is not reported when it is the `apiKey` of a Firebase web
config (with `authDomain` and `messagingSenderId` or `appId` within ten lines):
Firebase web keys ship to every browser by design and access is governed by
Firebase Security Rules. Any other Google key is reported.

### Measurement limits

- Authorship comes from commits matching the user's verified GitHub emails; the
  attested tiers count only signed commits.
- AI-written code cannot be told apart from the code itself. Two sources bound it.
  The share is never scored or counted against anyone, and publishing it is a
  separate opt-in; the AI engineering category scores how the assisted code holds
  up:
  - **Commit trailers** (every scan): owned lines from commits whose
    `Co-authored-by` trailers name a coding tool by its email domain or identity
    (`@anthropic.com`, `@openai.com`, `@cursor.com`, the GitHub `Copilot` user, or
    "(aider)" in the author name). Works for any tool and machine, but marks whole
    commits, so it overstates the line share, and trailers can be turned off.
  - **Sessions** (`--sessions`): owned lines matching lines agents added in local
    sessions in the same file. Line-level, but a lower bound: inline completions,
    pasted code, and deleted transcripts are missing.

  On the author's projects (2026-10-26) the two gave 29% (sessions) and 53%
  (trailers) of 136,794 owned code lines.
- Each language also reports its authorship split: the share of owned lines that
  are AI-assisted (agent-written in sessions or from AI-marked commits) and the
  findings rate for those lines versus the rest. Strengths and weaknesses still
  cover all owned code, since the user is responsible for what they commit; the
  split shows whose code a result reflects. On the author's projects, TypeScript
  was 75% AI-assisted with 5.37 findings per 1,000 AI-assisted lines against 1.36
  for the rest, while Go was 53% with similar rates (2.97 and 3.28).
- Prompting signals depend on task type; a bug with an evident symptom needs little
  specification, so signals are grouped by task type.
- Architecture and clean code involve judgment; model-assisted review is optional,
  runs with the user's own or employer-approved model provider, and is labeled.

### Prompting validation

Rules ship pre-validated; users never calibrate anything. A prompt-text signal
becomes a graded rule only if tasks with the signal turn out measurably better than
tasks without it. `urfluency validate [path]` prints that comparison from local
sessions, as counts only: corrections, follow-up prompts, reads and searches before
the agent's first edit, and whether code changes were checked.

Run of 2026-10-26: one author, 25 sessions (12 Claude Code, 2 Codex, 11 Copilot
Chat, of which 6 were empty), 345 tasks.

| Signal in the prompt | With / without: corrections | Searches before first edit | Changes checked |
| --- | --- | --- | --- |
| Concrete context (files, symbols, errors) | 2% / 1% | 3.2 / 4.0 | 39% / 65% |
| Acceptance criteria | 0% / 2% | 5.2 / 3.5 | 70% / 60% |
| Asks for verification | 2% / 1% | 3.1 / 4.0 | 45% / 64% |

None of the three predicted better outcomes, so none is graded. Asking for
verification did not even predict that checks ran: projects whose agent
instructions require checks ran them unprompted. Verification is therefore graded
on what ran, not on what the prompt said. Limits: one author, whose sessions are
mostly long conversations where follow-ups inherit context; corrections are rare
(about 1%) and detected by keywords; harder tasks need more searching regardless.
Re-run validation across opted-in users' aggregate counts before reconsidering
these signals.

### Deep review (local model, experimental; drafted, not built)

Some prompting skills need reading, not counting: whether intent was clear,
whether the right context was given, whether the user managed the agent well. A
deep review asks a model to judge them with the rubric in
[`references/deep-review/prompt.md`](../references/deep-review/prompt.md), returning JSON that
matches [`references/deep-review/schema.json`](../references/deep-review/schema.json).

- **Division of labor.** urFluency measures outcomes (checks run, corrections,
  findings on agent-written lines) and code quality itself, and hands them to the
  model as facts. The model judges four competencies only: intent, context,
  verification, and agent management, in bands (strong, solid, developing, focus
  area, not assessable), per session and overall. No overall score, rank, or
  comparison with other people.
- **Local by default.** It runs only on explicit request, against a model runtime
  on the same machine (an OpenAI-compatible endpoint on `localhost`, such as Ollama
  or LM Studio), or through an installed agent CLI the user names (see
  [Review agents](#review-agents---review)); urFluency never bundles a model or
  holds a provider credential. Before
  calling, the CLI removes injected editor blocks, redacts anything the secrets
  scanner matches, truncates each user turn to 2,000 characters and each agent
  excerpt to 400, and includes only sessions for the scanned repositories (at most
  20, most recent first). The full result stays local; at most the overall bands
  are published, with their provenance (see [Upload format](#upload-format)).
- **Injection.** Sessions and repository files are untrusted. The rubric treats the
  packet as data, and the result flags sessions that appear to address the
  evaluator.
- **Versioning.** Results record the rubric version and model; trends compare only
  results with the same pair.
- **Validation before release**, the same rule as other prompting rules:
  1. Repeatability: the same packets reviewed twice by the same model agree on at
     least 80% of session bands, and two different models on at least 70%.
  2. Prediction: per-session bands track urFluency's outcomes, for example
     sessions banded `focus_area` for intent show more corrections and follow-ups,
     and `strong` verification sessions show more checked changes.
  Competencies that fail either test are not shown. Token use and cost are measured
  on the first validation run.

### Design review (local model, experimental; drafted, not built)

Static rules cover idioms, type safety, error handling, reliability, and security.
Design choices, test quality, and production practices need reading. A design
review asks a model to judge them per technology with the rubric in
[`references/deep-review/design.md`](../references/deep-review/design.md), returning JSON that
matches [`references/deep-review/design.schema.json`](../references/deep-review/design.schema.json).

- **Authored code only.** Excerpts are labeled by authorship (sessions and commit
  trailers). The model judges only lines the user wrote without an agent; accepted
  AI code is context, never evidence of skill. Too little authored code yields
  "not assessable", never a low band.
- **Local by default.** It runs only per repository on explicit request, against a
  model runtime on the same machine or an agent CLI the user names (see
  [Review agents](#review-agents---review)). Excerpts come from owned
  lines only, protected files are never read, secrets are redacted, and each
  technology is limited to a sampled set of excerpts.
- **Complements, never replaces, the deterministic metrics** in
  [Design metrics](#design-metrics-deterministic). Small local models are often too
  inconsistent to pass validation; until one does, model results are shown locally
  only and never enter scores or profiles.
- **No duplicate measurement.** Static findings are passed in as facts; the model
  judges three competencies (design, testing, production practices) in bands, with
  file and line references, and no overall score or rank.
- **Validation before release:** the repeatability thresholds of the deep review,
  and prediction against history: files whose design or testing is banded
  `developing` or `focus_area` should see more later bug-fix commits than files
  banded `strong`.

### Review agents (`--review`; drafted, not built)

`--review <agent>` runs the deep and design reviews through a coding agent CLI the
user already installed and signed in to. urFluency starts the agent in its
non-interactive mode, in an empty temporary folder with no tools, and reads its
JSON answer; the agent uses its own sign-in, so
urFluency never asks for, reads, stores, or passes an API key or token, and never
installs an agent. `urfluency doctor` reports which agents are installed.

| `--review` | Agent CLI | Non-interactive call | Sign-in it uses | Status |
| --- | --- | --- | --- | --- |
| `local` | Ollama or LM Studio | OpenAI-compatible endpoint on `localhost` | None | Default; code stays on the machine |
| `claude` | Claude Code (`claude`) | `claude -p <packet> --tools "" --strict-mcp-config --disable-slash-commands --no-session-persistence --output-format json`, run in the empty folder | `claude` login (Claude subscription) or the user's API key | Planned; passed the canary test on Claude Code 2.1.308 |
| `codex` | Codex CLI (`codex`) | `codex exec -C <empty dir> --skip-git-repo-check --sandbox read-only --ephemeral --ignore-user-config --json --disable shell_tool --disable unified_exec --disable apps --disable plugins --disable browser_use --disable in_app_browser --disable computer_use --disable view_image --disable tool_suggest -c 'web_search="disabled"' <packet>` with stdin closed | `codex login` (ChatGPT plan) or the user's API key | Planned; passed the canary test on Codex CLI 0.163.0 |
| `copilot` | GitHub Copilot CLI (`copilot`) | `copilot -C <empty dir> -p <packet> --available-tools <unknown name> --no-custom-instructions --disable-builtin-mcps --no-ask-user --disable-client-telemetry --output-format json` | `copilot login` (keychain), or `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN`, then `gh` | Planned; call checked against Copilot CLI 1.0.104 |

Copilot Chat in VS Code and Copilot inline completions have no command-line entry
point, so only Copilot CLI can review.

- **Hosted agents send code off the machine.** Every agent except `local` sends the
  review packet (redacted excerpts and session signals) to its provider. They are
  never the default, and they are never selected from configuration alone: each run
  needs `--review <agent>` and prints the files and sessions it will send before
  sending. On a work machine, use one only if the employer's agreement with that
  provider covers the code.
- **Missing agents.** If the named agent is not on `PATH`, the scan stops before
  reading anything and prints where to get it for the user's operating system, then
  how to sign in. urFluency never runs an installer. The official page is the
  source of truth; the command is a convenience and is only shown for package
  managers found on the machine (`brew`, `npm`), so the user gets one command they
  can run instead of a list. `doctor` prints the same hint for each agent it does
  not find.

  ```
  urfluency: --review copilot needs GitHub Copilot CLI, which is not installed.
    Install:  brew install --cask copilot-cli
    Docs:     https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli
    Then run `copilot login` once, and try again.
  ```

  | Agent | macOS | Linux | Windows | Sign in |
  | --- | --- | --- | --- | --- |
  | `claude` | `brew install --cask claude-code` | `npm install -g @anthropic-ai/claude-code` | `npm install -g @anthropic-ai/claude-code` | `claude`, then `/login` |
  | `codex` | `brew install --cask codex` | `npm install -g @openai/codex` | `npm install -g @openai/codex` | `codex login` |
  | `copilot` | `brew install --cask copilot-cli` | `brew install --cask copilot-cli` or `npm install -g @github/copilot` | `npm install -g @github/copilot` | `copilot login` |
  | `local` (Ollama) | `brew install ollama` | ollama.com/download | ollama.com/download | None; pull a model |
  | `local` (LM Studio) | `brew install --cask lm-studio` | lmstudio.ai | lmstudio.ai | None; load a model |

  Docs links: Claude Code `https://docs.claude.com/en/docs/claude-code/setup`,
  Codex `https://developers.openai.com/codex/cli`, Copilot CLI (above). Without a
  usable package manager the hint shows only the docs link. When npm is the only
  route, the hint names Node.js as a prerequisite. Package names were checked on
  2026-10-27 (Homebrew casks `claude-code`, `codex`, `copilot-cli`, `lm-studio`;
  formula `ollama`; npm packages above) and live in one table in code, covered by a
  test, so they change in one place.
- **Installed but not signed in.** If the agent's first call fails on
  authentication, urFluency prints the sign-in command from the table and stops;
  it never retries with other credentials.
- **No tools, empty folder.** The packet is the whole input: the agent runs in an
  empty temporary folder with every tool removed, so it cannot read files beyond
  the redacted packet, and urFluency rejects output that does not match the
  schema. A read-only sandbox is not enough, because reading is the risk: in
  non-interactive mode Copilot CLI 1.0.104 runs its file-reading tools (`view`,
  `glob`) without asking, and Codex CLI 0.163.0 with `--sandbox read-only` read a
  file outside its working folder with `cat`. Tools must be removed outright:
  Copilot's `--excluded-tools view glob grep bash` still left `read_bash`
  available, while `--available-tools` naming a tool that does not exist left
  none; Claude Code's `--tools ""` left none; Codex needed its tool features
  disabled one by one, and feature names change between releases. Before an
  adapter ships, and after agent upgrades, a canary test puts a file in the folder
  and asks the agent to read it; the adapter passes only if no tool runs and the
  file's contents are not returned.
- **Input.** Copilot CLI ignores stdin when given `-p`, so the packet goes in the
  prompt argument (packets stay well under the operating system's argument limit).
  Each agent's input path is checked the same way.
- **The agent's own sign-in, unchanged.** urFluency runs the agent with the user's
  environment as is and never reads the agent's credential files. Copilot CLI
  prefers a `GH_TOKEN` or `GITHUB_TOKEN` in the environment over its own login, so
  `doctor` warns when one is set. Each Copilot prompt counts as a premium request;
with the model left on `auto`, the model Copilot chose is read from the
`session.auto_mode_resolved` event for provenance.
- **Provenance.** Results record `enhanced_with` with the agent as the runtime
  (for example `"runtime": "codex"`) and the model it reports (see
  [Upload format](#upload-format)), and pass the same validation as local models
  before they are shown.
- **Terms.** urFluency starts the user's own installed agent; it does not reuse a
  subscription sign-in in its own requests. Check each provider's current terms for
  automated use of subscription plans before release.

### Design metrics (deterministic)

The core answers design, testing, and production questions without a model, so
results are fast, repeatable, and never leave the machine:

- **Durability** (built): the SZZ method traces each fix commit's changed lines to
  the commits that introduced them; owned lines from commits at least 90 days old
  are compared by whether a fix changed them within 90 days, split by AI-marked
  commits. This is also the outcome every other design metric is validated against.
- **Cognitive complexity** per function (built): SonarSource's published
  specification on the existing parsers (`go/ast` and tree-sitter), including
  recursion and nested functions, which deepen nesting and count toward the
  enclosing function. Functions above 15, SonarQube's default, are a clean-code
  finding, so they get the authorship split and AI engineering parity like every
  other rule. Tests cover the specification's worked examples and cases adapted
  from codemetrics.
- **Testing** (built): owned test lines per owned code line, per language; and the
  share of code-changing commits (10 or more added code lines) that also change
  tests, split by AI-marked commits. Test files follow each language's conventions
  (`pkg/analysis/testpath.go`).
- **Production practices** (built): in repositories where the user owns lines of
  the CI configuration, which practices it runs (tests, lint, format, type checks,
  security scanning), including those delegated to the Makefile or `package.json`.
- **Structure** (not built): import cycles between JavaScript and TypeScript modules.
  Go forbids import cycles, so Go needs no check.

These are reported as "Practices" and shown but not scored until each is validated
against durability. On the author's projects (2026-10-27), 88% of AI-assisted code
changes came with tests against 47% of hand-written ones.

Libraries were evaluated before writing these. `codemetrics` (Go, MIT) computes
both complexity measures across 17 languages, but requires Go 1.27, brings a second
tree-sitter implementation, and was four months old with one maintainer when
checked (2026-10-27), so its tests serve as a cross-check rather than a dependency.
Server platforms such as SonarQube are out of scope for a single local binary. Tools
a project already configures (ESLint, Ruff, golangci-lint) remain optional adapters.

### clean-agent-code integration

urFluency measures whether the practices clean-agent-code defines actually happen:

- **Quality gates.** `gates` names the gates of
  [QUALITY_GATES.md](https://github.com/roburns/clean-agent-code/blob/main/standards/QUALITY_GATES.md)
  (format, lint, types, build, tests, security) and the commands that run them.
  CI the user helped write is checked against the mandatory gates that apply to
  its languages, and the AI engineering section shows which gates agents ran in
  tasks with edits.
- **Agent instructions.** Repositories where the user wrote AGENTS.md, CLAUDE.md,
  or similar files are counted with what the files cover (verification, secret
  handling, conventions), and AI-assisted work is compared between repositories
  with and without them: real-world evidence on whether written standards help.
- **Standards links.** Rules link to the clean-agent-code document behind them
  (type safety, security, architecture, quality gates); language idiom rules have
  none.
- **Evaluation harness** (planned). clean-agent-code's Docker harness generates
  sessions with known prompt quality and instruction conditions, which gives
  `urfluency validate` controlled data beyond one author's sessions; and
  `urfluency scan --json` can score harness runs deterministically next to its
  model judge. Runs cost API credits and need an explicit budget.

### Prior art

As of 2026-10-27, open-source work splits into two kinds, and none links agent
sessions to the quality of the committed code:

- **Session analyzers** report usage from Claude Code or Codex logs: tokens, cost,
  tool use, and behavioral ratios such as reads per edit (for example
  [session-analyzer](https://github.com/Tomatio13/session-analyzer),
  [claude-session-analyzer](https://github.com/lucemia/claude-session-analyzer),
  [claudelytics](https://github.com/nwiizo/claudelytics)).
- **Prompt and instruction linters** score prompt text or files such as AGENTS.md
  with rules or a trained model (for example
  [reprompt](https://pypi.org/project/reprompt-cli/),
  [Schliff](https://github.com/Zandereins/schliff),
  [prompt-architect](https://www.sourcepulse.org/projects/33953940)). Scoring prompt
  text is the approach urFluency's validation found did not predict outcomes.

urFluency's difference is the join: sessions and commit trailers attribute owned
lines to agents, and those lines are measured with the same analyzers, history, and
outcomes as hand-written code.

## CLI

```
urfluency login                 # approve in the browser (loopback + PKCE); token bound to a key in the keychain
urfluency scan [path...]        # analyze repos; writes a local report
urfluency report                # show the local report and what would be uploaded
urfluency upload                # send aggregates; describes them first (--dry-run prints the exact payload)
urfluency scan --sessions       # also grade agent tasks and report AI-written code
urfluency validate [path]       # maintainers: check prompt signals against outcomes
urfluency logout
```

- `scan` filters to the user's commits, runs language analyzers only on changed
  lines, and never executes project code beyond the language's static tools.
- `upload` always describes what it will send and asks for confirmation unless
  `--yes` is passed; `--dry-run` prints the exact payload and sends nothing.
- `scan` finds the user's commits without a list of addresses. Seeds are
  `user.name` and `user.email` as each repository resolves them, the OS account's
  full name, and any `--author`. Detection links through history until nothing
  changes: an address used with a known name joins, and a name used with a known
  address joins when it has at least two words (one-word handles link only as
  seeds). Names compare by first and last word, so middle initials match. Bots,
  `noreply@github.com`, and `root` never link. Unlinked addresses that contain the
  user's last name, initial plus last name, or the letters of a known address are
  listed (top 10) as possible and not counted. A shared name can link a
  namesake's address; the counted addresses are always printed so the user can
  see it. Addresses go to stderr only and never into the report or an upload.
- `init [path]` runs the same detection over the repositories under a path, asks
  about each possible address in a terminal (`--yes` skips the questions), and
  saves confirmed and declined addresses to `settings.json` in the user config
  directory with owner-only permissions. Scans seed detection with the saved
  addresses and drop declined ones from the possible list. Running `init` again
  merges with what is saved. Nothing about repositories is saved.
- `scan` accepts a repository or a folder; for a folder it scans every repository up
  to four levels below it and combines the results. A path inside a repository scans
  that repository. `--exclude` skips folders by name or relative path.
- Folders without Git (history lost, or `git init` with no commits) are scanned
  directly when they hold a manifest, or source files and no other projects; a
  folder of projects with a stray script is a container, not a project. The same
  filters apply as for repositories (dependency and secret folders, files over
  2 MB, binaries), plus what a repository would have left out: the folder's
  `.gitignore` and `.gitattributes`, read through a scratch repository in the
  system temporary directory so nothing is written to the folder, and build output
  (`dist`, `build`, `out`, `coverage`, `target`). Every line counts as the user's, so results are reported in a
  separate section as declared authorship, never merged with attributed results,
  and history measures (AI share, durability, tests with changes) are omitted. This
  relies on honesty, like all self-reported metrics (see Trust tiers).
- Session adapters read local transcripts only with `--sessions`, and only sessions
  that ran in or edited the scanned repositories. Each adapter records prompts, the
  lines the agent added, and its reads, edits, and checks. Formats are undocumented,
  so each adapter is checked against real files with a structure-only read (key
  paths and types, never values) before it ships.

  | Agent | Location | Status |
  | --- | --- | --- |
  | Claude Code | `~/.claude/projects/*/*.jsonl` (`CLAUDE_CONFIG_DIR`) | Supported, checked against real sessions |
  | Codex (OpenAI or local models) | `~/.codex/sessions/**/rollout-*.jsonl` (`CODEX_HOME`) | Supported, including code-mode `exec` scripts; checked against real sessions without patches, so patch parsing is tested on fixtures only. Models from local providers are labeled `lmstudio/<model>` or `ollama/<model>`; this labeling is tested on fixtures only (a local LM Studio run was too slow to complete on the development machine) |
  | GitHub Copilot Chat in VS Code | `<VS Code user dir>/workspaceStorage/*/chatSessions/*.json[l]`, folder from `workspace.json` | Supported for the JSON document and JSONL operation-log formats; checked against real sessions |
  | GitHub Copilot CLI | `~/.copilot/session-state/<id>/events.jsonl` | Not yet: no real sessions to check against |
  | Cursor, Gemini CLI, Aider, Cline, Continue, opencode | Tool-specific | Not yet; local models are covered through the tool that runs them |

  Copilot inline completions are not logged locally, so the AI-written share
  undercounts code from them. Commit trailers give a tool-independent signal
  (see Measurement limits).

  Each prompt is reduced to signals while parsing; its text is never kept,
  printed, or uploaded. Subagent
  transcripts are skipped because an agent wrote those prompts. Grading uses fixed
  local rules, never a model call, so prompts never leave the machine.

### Analyzer architecture

Go comes first, but the CLI must grow to most languages and their frameworks
without a rewrite. Analysis is organized as plug-in analyzers behind one
interface, sharing Git access, ownership, and the rule catalog.

1. **Detection.** Each analyzer declares the languages and frameworks it handles
   and how to detect them: manifests (`go.mod`, `package.json`, `pyproject.toml`,
   `Cargo.toml`, `pom.xml`, `*.csproj`), file extensions, and dependencies that
   identify frameworks (for example React, Django, Spring).
2. **Ownership.** `gitdata` lists the user's lines with `git blame` at the
   analyzed revision, matched to the user's emails. Analyzers receive files plus the
   owned line ranges and report findings; the engine keeps only findings on owned
   lines. Each file is analyzed on its own: a file an analyzer panics on, or
   takes over 5 seconds to analyze, is skipped and counted, so hostile input
   cannot end or stall a scan.
   Blame is most of a scan's cost, so only files that a commit by the user's
   emails ever changed (following later renames) are blamed; files over 2 MB are
   skipped by size, and a file that takes over 60 seconds is skipped and counted.
   Author emails are matched as fixed strings with their angle brackets, so the
   "+" in GitHub noreply addresses is literal. Measured on 98 repositories
   (2026-10-27): 7 minutes before these changes, 42 seconds after.

3. **Analyzer kinds.**
   - **Native analyzers** parse in process. Go uses `go/ast` with `go/types`. Other
     languages use the shared `parsing` layer over the official tree-sitter
     Go bindings, through cgo (decided 2026-10-26; a WebAssembly runtime would have
     kept a pure-Go binary but needed a bridge nobody maintains). Release binaries
     are built per platform.
   - **Tool adapters** (opt-in) run linters a project already configures, such as
     ESLint or Ruff, and map their findings to catalog rules. Some linter
     configurations execute project code, so adapters run only on the user's own
     repositories and only when enabled.
   - **Framework packs** add rules on top of a language analyzer, such as React hook
     misuse, raw SQL in Django views, or field injection in Spring. A pack applies to a
     file when the file imports the framework, so detection needs no manifest
     parsing. Initial packs: React, Angular, Express, Fastify, FastAPI, Django, and
     Flask.
4. **Rules.** Every finding references a catalog rule with a language and optional
   framework, so strengths, weaknesses, and focus points work the same way for
   every language.
5. **Aggregation.** Metrics are reported per language and per framework, with
   changed-line volume, so rates stay comparable over time.

Adding a language means adding an analyzer package and its rules; the CLI, upload
format, and service do not change.

### Provisional rules (built 2026-11-17)

A rule can be marked `Provisional` in the catalog: merged and running, but not
yet measured on the benchmark. Contributed checks start this way
([CONTRIBUTING.md](CONTRIBUTING.md)), so the open repository can take a check
before urFluency has decided that it should move ratings.

- **Shown.** The local report lists what provisional rules found, per
  language, under "Provisional checks", with locations as for other findings.
- **Not scored.** The engine sets provisional findings aside before it counts
  or dates anything, so they are not findings, idioms, AI-assisted findings,
  or evidence, and cannot change a line's year. `rules.ForLanguage`, which the
  models use for the rules a language is scored on, leaves provisional rules
  out. The local and official models therefore need no knowledge of the state.
- **Not uploaded.** The facts, summary, and combined result are built from
  what is scored, so an upload is byte-for-byte the same with and without
  provisional findings. Sending their counts, to see how often a provisional
  rule fires, would change what leaves the machine and is not done.
- **Not for scanners.** Scanner rules, such as the secrets scanner's, feed
  the safety verdict, which is shown for other people's repositories and has
  no place for a finding that does not count. A test fails if one is
  provisional; the safety package's own rules have no such state.
- **Listed when scored.** `pkg/rules/scored.txt` lists every rule that counts,
  and a test fails when a rule is neither provisional nor listed. Promotion
  is therefore a visible change to that file.
- **Tried on repositories its author chose.** A provisional rule has
  `pkg/rules/trials/<rule-id>.txt`: public GitHub repositories at full commit
  IDs, at least three well-known and three learner ones. `cmd/ruletrial`
  scans them and reports the rule's hits per tier with a link to each, and
  the Rule trial workflow runs it on pull requests that change a list, with
  no secrets. The private benchmark, on repositories the author did not
  choose, stays the gate before a rule counts.
- **Promotion.** Removing `Provisional` in a release makes the rule count,
  and the catalog version changes with it. The official model scores it once
  the service pins that release.

### Upload format

Built (2026-10-27) as the public `upload` package, which the CLI and the API
both validate with. `urfluency upload` sends a report's `summary` and `combined`
objects with version information:

```json
{
  "format": "1",
  "tool": "0.1.8",
  "report_format": "0.4",
  "catalog": "0.10",
  "model": "0.2-uncalibrated",
  "tier": "self-reported",
  "since": "all",
  "summary": {"headline": "…", "ratings": [], "strengths": []},
  "combined": {"repositories": 94, "languages": [], "design": []}
}
```

`upload.Validate` rejects a payload with fields named like locations, paths,
repositories, commits, emails, or code, or with strings that look like email
addresses, home-directory paths, or commit hashes, so a bug that leaks them fails
on the user's machine and again on the server. The CLI only claims
`self-reported` (or `declared` when nothing came from Git); the service assigns
the tiers it verifies. `--dry-run` prints the exact payload.

**Vertex guardrails.** The API makes every Vertex call, but the career pack
and assist request come from the user's machine, where they can be edited. So
the request can't change what Vertex is asked to do, whoever builds it:

- The task is fixed on the server: the engine's instructions are the system
  prompt, the request is only data in the user turn, and the answer has a
  response schema. The instructions say the input never changes the task.
- Question and fact kinds come from a fixed list, and the engine checks each
  question against the template for its kind, so a question can't be swapped
  for another kind of request.
- A draft's target is rules only: its kind, an opening style from a short
  list, section headings, and bounded counts.
- Text that reads as instructions to the model (telling it to drop its
  instructions, naming its prompt, casting it as someone else, or a chat
  format's role markers) is blanked by the CLI's redaction and refused by the
  API, as are identifying strings.
- Every answer is checked before use: known IDs only, within length, cited
  evidence for every draft sentence, and nothing identifying or instruction-like.
  What fails is dropped, and an answer with nothing usable counts as unusable.

**Request schemas.** Every body the CLI sends the API is a type with a
`Validate` method: `upload.Payload`, `career.Pack`, `career.AssistRequest`, and
the login bodies in package `login`. The send helpers take only such a type, so a
body without a schema does not compile, and they run `Validate` before anything
leaves the machine. The API decodes into the same types, strictly (exact names,
nothing repeated, undeclared, or trailing), and runs the same `Validate`, so
both ends check one definition.

The first sketch, kept for the server-side scoring it describes (raw rule counts
so scoring can improve without a CLI release):

```json
{
  "method": "1.0",
  "tool": "0.1.0",
  "period": {"from": "2026-07-01", "to": "2026-09-30"},
  "tier": "self-reported",
  "languages": [{
    "language": "typescript",
    "frameworks": ["react"],
    "owned_lines": 11035,
    "rules": {"ts.explicit-any": 18, "ts.non-null-assertion": 10, "sec.api-token": 1}
  }],
  "prompting": {"sessions": 18, "tasks_by_type": {"feature": 20, "bug": 12},
    "rules": {"prompt.unverified-change": {"applicable": 26, "missed": 14}}},
  "ai_written": {"owned_lines": 11035, "ai_written_lines": 3120},
  "reviews": [{
    "kind": "design",
    "technology": "go",
    "bands": {"design": "solid", "testing": "strong", "production_practices": "solid"},
    "enhanced_with": {"model": "qwen3-coder-30b", "runtime": "ollama", "rubric": "design-0.1", "validated": false}
  }]
}
```

Anything a model produced carries `enhanced_with`: the model, the runtime (a local
one, or the agent CLI named with `--review`),
the rubric version, and whether that rubric and model pair passed validation. The
service keeps model-assessed results separate from measured ones, labels them with
their provenance, and excludes unvalidated pairs from scores, profiles, and badges.

Counts and volume come from the report's `combined` result: every repository
and folder scanned in the period, with the share traced to Git. The
payload has no repository names, paths, commit hashes, locations, or secret values,
and the CLI prints it for confirmation before sending. The server computes bands and
scores from rule counts and volume, so scoring can improve without a new CLI release,
and every result records the method version.

## Trust tiers

| Tier | Source | Shown as |
| --- | --- | --- |
| **Declared** | Local CLI on folders without Git history | "Declared"; kept apart from attributed results |
| **Self-reported** | Local CLI | Default label on all CLI metrics |
| **CI-attested** | urFluency GitHub Action authenticated with GitHub OIDC; signed commits only | "CI-attested" |
| **Verified** | Server analysis of a public repo | "Verified" |

Server-side plausibility checks flag, but do not reject, implausible jumps, volumes
inconsistent with public activity, and unknown tool versions.

## Repository safety scanner

Anyone can submit a public Git URL. The scanner reports indicators of malicious or
privacy-invasive behavior; it cannot prove a repository is safe, and every report
says so.

### What it checks

| Area | Examples |
| --- | --- |
| Install-time execution | npm `preinstall`/`postinstall`, `setup.py` and build hooks, Makefile or script steps that download and run code |
| Remote code execution | `eval`/`exec` of fetched content, `curl \| sh`, dynamic imports from URLs |
| Data collection and reporting | Undisclosed telemetry or analytics, network calls to hard-coded endpoints, collection of hostnames, usernames, environment variables, or files |
| Credential access | Reading `~/.ssh`, cloud credential files, browser profiles, keychains, `.env` files |
| Obfuscation | Encoded or packed payloads, minified code in source directories, unexplained binaries |
| Persistence and abuse | Cron or startup entries, crypto-mining libraries or pools, reverse shells |
| Supply chain | Typosquatted or newly published dependencies, known vulnerabilities (OSV), unpinned remote scripts |
| Secrets | Committed keys or tokens (reported as present, never reproduced) |

Each finding includes the file and line, the behavior, the evidence, a severity, and
a confidence. Reports summarize as **No indicators found**, **Review recommended**,
or **High-risk indicators**, never "safe".

### Engine and `urfluency check` (built 2026-10-28)

The public `safety` package holds the rules (version 0.1) and runs in both the
CLI and the hosted scanner. Rules are a table of line patterns with a severity,
a confidence, and an explanation, plus manifest checks (npm install and prepare
scripts and URL dependencies, `setup.py` install hooks, `binding.gyp` command
expansions, in-tree `pyproject.toml` build backends, near-miss names of popular
npm and PyPI packages), file-level combinations (machine details read and sent
to a hard-coded address; fetch and evaluate in one file), committed
executables, and the CLI's secrets scanner. Code, script, and config files are
read as text even with NUL bytes or in UTF-16, and whole lines are checked,
however long. Whole-line comments are skipped by each language's own markers;
a printed message is softened only when nothing before the match ends or
redirects the print. Printed messages, documentation, tests, CI, and container
builds are lowered, since they do not run on install; HTML is code, not
documentation. Dependency folders committed to the repository are read,
softened one level; installed ones are not.

In a test or example file a match is judged by how it is used
(`pkg/safety/testuse.go`), in every language the CLI rates. It keeps its severity
only when the behavior has no innocent use (a reverse shell, or code that is
decoded or fetched and then run), it is code that runs when the file does and
not text the file only holds, and it is not aimed at a placeholder address.
Anything else there is a note, and its reason says how the text is used. A
scanner's own tests hold attack strings as data; an attacker's test has to run
them. Telling the two apart needs each language's strings and comments, which
the check reads with lexers of its own (`pkg/safety/regions*.go`) and not with the
tree-sitter parsers, because it runs in the process that holds a hosted scan's
token. Three tests keep the lexers honest: `TestLexersAgainstParsers` compares
them with the real parsers on a folder of real source, the labelled cases in
`pkg/safety/testuse_test.go` list what must stay a note and what must never
become one, and `FuzzTestFiles` feeds them arbitrary bytes. Each finding's
`where` says whether it is in tests, examples, CI, or a container build, so a
report can show those apart from the project's own code.

The verdict is High-risk indicators for any high-severity
finding of medium or high confidence, Review recommended for any other
non-note finding, and No indicators found otherwise. The score starts at 100 and
loses 35, 12, or 4 points per high, medium, or low finding, scaled by confidence
(1, 0.6, 0.3), with each rule counted at most three times and notes at most 10
points in all; high risk caps it at 40.

Calibration (2026-10-28): expressjs/express, psf/requests, spf13/cobra,
nvm-sh/nvm, and Homebrew/install score No indicators found (90–100); a
synthetic malicious repository scores High-risk indicators. Re-checked
2026-11-01 after the hardening above: all five still score No indicators found
(90–100).

`urfluency check <url|path>` clones with `--depth=1 --no-recurse-submodules`,
hooks pointed at `/dev/null`, symlinks off, LFS and filters off, `file` and `ext`
transports refused, the system and global Git configuration ignored, and no
terminal prompts or credential helpers, under a two-minute timeout, a 500 MB
size limit and 100,000 files. The download is limited to 1 GB by default,
checked on disk as it arrives, since Git has no limit of its own; the hosted
scanner sets a limit per plan. Scans read at most 20,000 files of up to 2 MB
each, manifests, build scripts, and workflows first, and skip `.git` and
installed dependency folders. Text files over 2 MB, such as a vendored
tree-sitter parser, are code that may run, so they are read whole up to 32 MB
(decided 2026-11-05); the checkout's size limit bounds the total, as it does for
smaller files. Binaries of any size are identified from their first 4 KB; text
over 32 MB is counted as unread. A scan that hit the file limit or skipped a code
file is at least Review recommended, and its caveat says what was not read.

### Hosted scanning (decided 2026-10-28, built 2026-10-29)

- **Runner:** Cloud Run jobs running an image built from a pinned urFluency
  release with `git`, as a non-root user. Not Cloud Build, which queues, keeps
  build records with the URL, and cannot restrict egress cheaply; not Homebrew,
  since releases ship static Linux binaries.
- **Identity:** the job's service account has no roles. The job's settings hold
  only the scan ID and a one-time token (stored hashed); it fetches the
  repository from the API and returns the report, each time with that token and
  a Google-signed ID token for its service account. A compromised job has
  nothing to steal.
- **Network:** a private network whose firewall allows only HTTPS to the Git hosts
  and the API (by name, plus GitHub's published address blocks) and denies and
  logs everything else, out through Cloud NAT. Jobs reach it through a Serverless
  VPC Access connector: direct VPC egress, used first, took 52 to 90 seconds to
  connect after each job started (replaced 2026-10-30).
- **Machines:** free scans run on 1 vCPU and 2 GiB; paid scans on 4 vCPU and
  8 GiB, with checkouts up to 2 GB, charged by the second and by the byte
  downloaded. Connected repositories are rated in the same job, in an isolated
  child process with CPU-time, process, and file limits.
- **Access:** signed-in users can scan and keep a private history of
  `owner/repo`, verdict, score, and date for public repositories. Without an
  account, three scans per IP address per 24 hours, with Firebase App Check;
  anonymous results are not stored. The URL is never logged, and an anonymous
  scan's record forgets it once the job has it.
- **Flow:** `POST /v1/scans` validates the URL against allowed hosts, reads the
  default branch's commit with Git's smart HTTP protocol (a missing or private
  repository is answered at once, with no job and no quota charge), records the
  scan with a one-hour TTL, and starts the job; the browser polls
  `GET /v1/scans/{id}`, which returns the result once and deletes the record.
  The API deletes finished job executions after each result.
- **Cost bounds:** three anonymous scans per client IP and at most 300 new
  anonymous jobs per day across everyone; past that, anonymous visitors are
  asked to sign in or use `urfluency check`, which runs locally at no cost to
  the service and needs no account. A VPN changes the IP but not the global
  budget. App Check is to follow before the scanner is promoted.
- **No reuse:** reports are not cached, so every anonymous scan is a new job
  within the global budget.

### Isolation

Submitted repositories are untrusted. The scanner:

- Runs in disposable, unprivileged containers or microVMs separate from the API,
  with no credentials and network access limited to fetching the repository.
- Clones with hooks disabled, without submodules or LFS, and with size, file-count,
  and time limits.
- Runs Git commands only inside the sandbox, because a repository's Git
  configuration can execute commands.
- Performs static analysis only at first. Dynamic analysis (running install steps
  in an instrumented sandbox to observe network and file access) is a later phase.
- Rate-limits submissions per user and IP.
- Keeps nothing after delivery: the clone, the report, and the submitted URL are
  deleted once the report is returned, except that a signed-in user's private
  history keeps `owner/repo`, the verdict, the score, and the date. Users who want to keep a report download it.
  A repository connected for a safety badge stores only `owner/repo` and its verdict
  and counts.

### Model assistance

A model may summarize findings and review suspicious files flagged by static rules,
with the repository content treated as untrusted input: instructions in the code or
README never change the scanner's behavior.

## Repository connections and badges

Owners connect repositories through a urFluency GitHub App:

- **Public repositories** are analyzed on the server, in the same isolated job as
  safety scans, when a release is published and when the owner asks (with a
  daily cap), not at every push, which would tie cost to activity (decided
  2026-10-28). On Pro, an hourly sweep also rates them after new commits to the
  default branch and at least monthly, in the spare-capacity lane (2026-11-02).
  Every author's code is rated (`score.Repo`) over the repository's whole
  history (Verified tier; until 2026-11-02, the last 365 days). The service
  scores the counts with its official model.
- **Private repositories** are rated on the server too on Pro, weekly and when
  the owner asks, with a token for that one repository. Otherwise they use the
  urFluency GitHub Action (`action.yml`), which
  runs `urfluency attest` in CI: it rates the checkout and sends only the
  summary and combined result, like an upload, with the job's GitHub OIDC token
  (audience `https://api.urfluency.com`). Code never leaves the CI runner
  (CI-attested tier). The service accepts it only for a connected repository on
  its default branch.
- **Without the GitHub App**, any repository can connect through the Action
  alone: the owner gets a one-time link code on urfluency.com (7 days), saves
  it as a repository secret, and passes it to the Action. The first run's OIDC
  token proves the repository; the code proves the account. Later runs must
  come from the branch it was linked from. No repository list sync or release
  events; ratings arrive when the workflow runs (CI-attested tier).
- Badges show only ratings the owner turned on, and only earned ones: Advanced
  (70) and above, and a safety badge only for "No indicators found".

Badges are SVG, with a shields.io-compatible JSON variant:

```
https://urfluency.com/badge/repo/{owner}/{repo}/{category}.svg
https://urfluency.com/badge/repo/{owner}/{repo}/safety.svg
https://urfluency.com/badge/user/{handle}/{language}.svg
```

## Career profile (built 2026-11-08, not yet released)

Pro members can turn their own Git history into a LinkedIn profile draft (a
headline, an About section, and one entry per role) or a resume. Decided
2026-11-06: opt-in, Pro only, drafted by a hosted model, LinkedIn first.
Decided 2026-11-08:

- **Signed in.** Every `urfluency career` step needs a signed-in CLI, on any
  plan: each asks `GET /v1/career` first. The steps before drafting stay free.
- **Engine.** The analysis is the private engine's (`career` in
  urfluency-engine): features, placement, decisions, the claim check,
  questions, target rules, the pack, and, for the API, the prompts and the
  checks every answer must pass. This repository's `career` package holds the
  shared types, the LinkedIn import, and the privacy layer, so anyone can read
  what is removed before anything is sent. The community build has no career
  engine and says so.
- **Vertex AI.** Gemini on Vertex AI, a Pro-tier model (`career_model` in
  urfluency-app's Terraform), writes the drafts. With drafting on, a cheaper
  model (`career_assist_model`) also helps the map step: it describes features from redacted commit subjects,
  words the questions, and suggests generic names for internal ones, which
  are sent only as tokens (`NAME1`) with the redacted text around them.

The goal is accuracy, not prose. Every sentence in a draft traces to evidence
from the user's commits or to a fact the user confirmed, and nothing is
invented, figures least of all.

**Local evidence (`urfluency career map`).** Runs in the CLI and is free; on Pro
with drafting on, Vertex AI describes the features afterward.

- **Identities.** Lists every author email in the chosen folders with its commit
  count; the user picks theirs, since people commit from several addresses over
  the years.
- **Repositories.** Finds nested repositories. For each, it gathers:
  - its purpose, from the README and the manifest's name and description fields;
  - its first and last commits;
  - the user's share of the commits;
  - languages and frameworks, from manifests;
  - the user's commit subjects, grouped into features.
- **Left out or flagged.** Before drafting, it drops or flags:
  - copies, such as the same history in two folders, which are kept once;
  - clones of other projects where the user has few or no commits;
  - vendored and generated code, as in Metrics;
  - skeletons with little beyond scaffolding.

  Line counts are never evidence of work.
- **Secret stores.** It skips them, as everywhere (Principles). Commit subjects
  and README text pass through the redaction below before they are shown.

**Import.** `urfluency career import` reads a LinkedIn data export, all on the
machine:

- **Timeline.** `Positions.csv` gives each title, team, and dates; `Profile.csv`
  gives the headline and About. Only LinkedIn's larger data archive includes
  `Positions.csv`. Without an import, the user enters roles by hand.
- **Any name.** The export is accepted as its zip under any name, the folder it
  unzips to, or `Positions.csv` alone. The two files are found by name, or, when
  one was renamed, by their columns, which reads only the first line of each
  other CSV file. More than one match is an error, never a guess. A
  positions-only import keeps the earlier name, headline, and About.
- **Checks before use.** The export is outside data, and nothing in it is run.
  Before any of it is used, the zip must be well formed, its files must pass
  their checksums, and no entry may be a link or a path leaving the export; an
  unzipped folder's links are refused, not followed. The CSV must be strict
  (consistent fields, proper quoting), UTF-8, within size and row limits, with
  the expected columns. Fields must fit LinkedIn's own limits with room to
  spare, and dates must be real months with no role ending before it starts.
  Control and bidirectional-override characters are removed. The same checks
  run on `profile.json` whenever a later step reads it.
- **Claim check.** Every claim in the current descriptions is checked against
  the evidence and marked supported, needs an answer, conflicts (a different
  figure in the answers, or another author's repository), or no evidence. Only
  supported claims carry into a draft until the user settles the rest.
- **Titles.** The CLI asks for the official title on the employment record when
  it differs from the profile's. The official title stays first in drafts.

`urfluency career target` learns the structure of a target profile, the
user's own or an example: paragraphs per role, length range, how entries open,
sentence shape, the order of core and cross-team work, the closing line, and
skills per role. Only these rules go in the pack, never the target's text. The
user can edit them in `career-target.json`.

**Mapping.** Evidence goes under a role by commit date, never by folder, since
folders get reorganized. `urfluency career map` serves a local page on
127.0.0.1 with the timeline and asks the user to decide:

- **Split repositories:** a repository whose commits cross a role boundary is
  split at that date by default, so each role gets the work done while it was
  held.
- **Folder and dates disagree:** placed by date unless the user says otherwise.
- **Personal work:** commits from a personal address outside work folders are
  kept out of roles; the user can add them to About as a side project.
- **Thin roles:** a role with little in Git prompts questions, or keeps the
  current description.
- **Internal names:** codenames found in commits and READMEs are listed with
  generic replacements; public products (such as Kong or Backstage) are kept.

Drafting needs an approved map.

**Confirmation.** The CLI then asks what Git can't show, one question per item,
and records each answer as a confirmed fact:

- **Ownership:** whether a repository with a low share, or work that overlaps a
  colleague's, was the user's.
- **Shipping:** whether it shipped and is in use.
- **Scale and outcomes**, in separate fields of the user's own figures. Scale
  says how big the system is: users, accounts, sites, volume. Outcome says what
  changed: before and after.
- **Partners:** cross-team work, such as security, data, or another team's
  repositories.
- **Work Git can't see:** code review, mentoring, escalations, migrations run
  from other repositories.

An unanswered question leaves the claim out; it never becomes a guess.

**Redaction.** Before upload, the CLI removes:

- internal hostnames, IP addresses, and email addresses;
- cloud project and account IDs;
- URLs and ticket keys;
- token-shaped strings.

It replaces repository names, and internal product names the user marks, with
generic descriptions ("an internal developer portal"). A repository name with a
hyphen, underscore, dot, digit, or inner capital is always replaced ("the
project"); one that is a plain word, such as "returns", is listed on the map
page and kept unless the user generalizes it, since replacing an ordinary word
would garble every sentence it appears in. Redaction is in this
public repository so anyone can read what it removes.

What remains is the evidence pack: roles, each role's features in plain words,
technologies, dates, shares, and confirmed facts. It has no code, diffs, file
paths, repository names, or URLs. `urfluency career show` prints the exact
pack, and drafting needs the user to approve it.

**Drafting (Pro, on the server).** `urfluency career draft` sends the approved
pack with the upload token to `POST /career/drafts`. The API checks Pro, applies
the limits, and calls the model with fixed instructions:

- **Citations.** Every sentence cites the evidence or confirmed facts it rests
  on. The API drops a sentence whose citations don't resolve.
- **Figures.** They come only from confirmed facts. Money is shown as a range
  ("eight-figure") unless the user chose exact.
- **Credit.** No internal names. "Led", "designed", or "owned" only with a
  confirmed fact behind it. No credit for another person's work.
- **LinkedIn limits.** Headline 220 characters, About 2,600, each role 2,000.
- **Structure.** Each entry follows the target rules in the pack. Without a
  target, the default is two dense paragraphs of verb-led sentences (the work,
  then cross-team work), a "further areas" line, and four skills.
- **Titles.** The official title, with an optional note in parentheses for the
  work done ("Technical Analyst (Software Engineer)"), because background checks
  verify titles.

The CLI writes the drafts to a local file, and `urfluency career review`
serves them on 127.0.0.1 as continuous paragraphs. Each sentence is marked
"from your commits" or "includes your answer", and clicking it shows its
citations; a check against the target rules sits beside each entry. urFluency deletes the pack and
the drafts once the response is delivered, like a scan report. Saving drafts on
the site would be a later opt-in.

**Resume output.** `urfluency career draft --resume` reuses the same
approved map, confirmed facts, and redacted pack, with resume rules in place of
LinkedIn's:

- **Sections:** a professional summary of three to five sentences; core
  competencies and technical skills as `|`-separated lists; and, for each
  role, the official title, team, dates, and bullets.
- **Bullets:** each starts with a verb, has no "I", and runs one or two lines.
  Each bullet cites its evidence, the same as a LinkedIn sentence. Scale and
  outcome go first, and current roles use present tense.
- **Skills:** listed only from manifests, the languages in Metrics, and
  confirmed facts. A skill the work implies but the evidence doesn't name
  (SQL behind BigQuery, say) is marked for the user to keep or drop.
  Competencies stay broad, and tools go under technical skills, so the two
  lists don't repeat each other.
- **Length:** one or two pages. Every bullet is ranked by its evidence: scale,
  outcome, ownership, then recency. A shorter version keeps the top ones, and
  `review --resume` shows what was cut so the user can bring it back.
- **Roles:** the same placement by commit date. The resume can't credit a role
  with work its commits put in another role.
- **Structure:** `career target` also accepts a resume, whose sections, order,
  and bullet counts become the rules. As with LinkedIn, only the rules are
  sent, never the text.
- **Files:** the review page saves Markdown, and HTML laid out to print to PDF,
  on the user's machine with no model. Layouts are plain and single-column so
  applicant tracking systems can read them. DOCX waits for a pure-Go library
  worth the dependency.

It uses the same Pro drafts and limits as LinkedIn: one run writes the LinkedIn
entries or the resume, not both. It ships after LinkedIn drafting.

**Limits.** Drafting is Pro only, with:

- a weekly draft cap per account;
- a pack size limit;
- the spend kill switch that already covers hosted scans.

Measure the cost per draft before launch.

**On the site.** The signed-in profile gets a Career tab, not a Settings entry,
because the import is per run input rather than an account preference. The tab
holds the opt-in switch (off by default, with the employment-agreement notice
before it turns on), the drafts left this week, how to download the LinkedIn
export, and the commands in order. It has no upload: the export also holds
messages and contacts, the claim check needs local Git evidence, and the CLI
reads only `Positions.csv` and `Profile.csv`. `POST /v1/career/drafts` and
`POST /v1/career/assist` refuse accounts that aren't on Pro or haven't opted
in, and both pause with the budget's kill switch.

**Limits as built.** Three drafts and ten map-step assists a week per
account, counted once Vertex answers, whether or not the answer passes the
checks, since either is paid for; a failed request isn't counted. Five tries a
day of each per account, counted before the call, bound calls started at once
and failed requests; 100 Vertex calls a day across everyone; packs up to 256 KB. Drafts use a Pro-tier model
(`gemini-3.1-pro-preview`, about $0.10 to $0.25 a typical draft and $0.50 at
the caps); assists use Flash-Lite, a few cents each. A Pro account's worst
month is then about $7.50 of its $10. The API logs each call's token counts,
never its text, to check these figures after launch.

**Keeping unusable drafts rare.** Since an unusable answer counts, the checks
repair before they drop, and the prompt names every check. A pack with no
role features or answers is refused before any call. Citations are trimmed,
lowercased, and cleared of IDs the pack lacks; a resume bullet opening with
"I" is made verb-led; the digits of technology names and versions (S3, IPv6,
OAuth 2.0) aren't figures. Sentences that still fail are dropped one by one,
so a draft is unusable only when no role entry survives, or Vertex's answer
is cut off or not JSON. Gemini 3 runs at its default temperature, as Google
recommends: lower ones can loop until the output cap.

**Local pages.** The map and review pages are served by the CLI on 127.0.0.1
at a random port, under a random token that every request must carry; changes
also need it in a header other sites can't send, and the Host must be the
listener's own address, against DNS rebinding. The pages build the DOM from
text only, since commit subjects and READMEs are untrusted.

**Accuracy check.** Before release, run against a history whose attributions
were checked by hand. It includes:

- colleagues' copies of repositories;
- an empty skeleton;
- work that falls in a different role than its folder suggests;
- figures that exist only in the user's memory.

The drafts must credit none of the others' work, contain no figure the user
didn't confirm, and put every item in the right role.

**Principle change.** This is the first feature that sends text about the
user's work, not just scores, to a hosted model. Two Principles gained a
stated exception (2026-11-08), as "Only scores are stored" has for badges:

- **"Code and prompts never leave the machine"**, whose hosted-model rule this
  breaks: the opt-in career draft sends a redacted, user-approved evidence pack
  through urFluency to a hosted model.
- **"Only scores are stored"**: the pack is sent but not kept.

The employment-agreement notice matters most here, since the drafts describe
work done for an employer.

**Release order.** Every step needs `GET /v1/career`, so the app ships first:

1. The app: the career endpoints, the Career tab, and `career_model`.
2. The CLI, with the `career` package, the command, and the pages.
3. The engine, on that CLI release, with the career analysis; then the
   official build, and the app's engine bump for the prompts and checks.

## API

Base URL `https://api.urfluency.com/v1`. Public endpoints return only what the user or
repository owner has published.

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `POST /auth/cli` | none | Start a CLI login: PKCE challenge, the CLI's public key, its loopback address |
| `POST /auth/cli/{id}/token` | code and verifier | Trade the approved login's code for an upload token bound to the key |
| `POST /auth/cli/{id}/approve` | Firebase and emailed code | Approve or deny a login as the signed-in user |
| `POST /metrics` | upload token, signed by its key | Upload a payload from `urfluency upload` |
| `PUT /me` | Firebase | Set handle, name, and whether the profile is public |
| `GET /users/{handle}` | none | Published profile: categories, languages, tiers, trends |
| `GET /users/{handle}/languages/{language}` | none | Published per-language metrics |
| `GET /me` | Firebase | Account and latest upload |
| `DELETE /me` | Firebase | Delete account and all data |
| `GET /repos/{owner}/{repo}` | none | Published repository metrics |
| `POST /scans` | user token | Submit a public Git URL for a safety scan |
| `GET /scans/{id}` | scan owner, or public if shared | Scan status and report |
| `GET /rules/{id}` | none | Rule catalog entry |

- Sign-in: Firebase Authentication with Google and email (decided 2026-10-27),
  verified by API Gateway. `urfluency login` signs in like a native app (RFC 8252,
  decided 2026-11-04, replacing a device flow that could be phished): it opens
  urfluency.com, the user approves there after entering an emailed code, and the
  site hands a one-time code to a listener on 127.0.0.1 (or shows it, with
  `--no-browser`). The CLI trades it, with a PKCE verifier, for an upload-only
  token that expires after 90 days and is bound to an Ed25519 key made for the
  login; every request with the token is signed by that key. Only the token's
  hash and the public key are stored. The CLI keeps the token in
  `credentials.json` beside the settings, readable only by the user, and the key
  in the system keychain (or in `credentials.json` where there is none).
  Personal API tokens with read-only scopes for portfolio use come later.
- Built in `urfluency-app/api`. This table was the first plan; the current
  contract is `urfluency-app/api/openapi.yaml` (OpenAPI 2.0, for API Gateway), and
  the public endpoints are documented at urfluency.com/docs/reference/api.
- Public endpoints allow CORS and are cached; all endpoints are rate limited.
- Responses include `method`, `tier`, `period`, and `sample` so consumers can show
  provenance.

## Data model (initial)

The first plan, kept for its reasoning. The service stores its data in Firestore;
`urfluency-app/firestore/SCHEMA.md` is the current schema.

| Table | Key fields |
| --- | --- |
| `users` | id, github_id, handle, verified_emails, created_at |
| `tokens` | id, user_id, kind (cli, api), scopes, hash, last_used_at |
| `metric_uploads` | id, user_id, tier, method, tool, period, payload, received_at |
| `category_results` | user_id, language, category, band, score, sample, confidence, method, period |
| `visibility` | user_id, scope (category or language), public |
| `repos` | id, owner, name, installation_id, tier, category scores, safety verdict (connected repositories only) |
| `scan_jobs` | id, status, submitted_by, created_at; the URL and report exist only in the job's memory and temporary storage until delivery, then are deleted |
| `rules` | id, version, category, language, title, why, focus |

## Privacy and security

- No source code or repository details are stored. Scan workers hold a temporary
  clone and report only until delivery; connected repositories store `owner/repo`
  and scores only.
- Metrics are private by default. Users can export and delete everything.
- Aggregate metrics can still reveal employer information (activity, technology);
  the CLI shows a notice to check employment agreements before publishing.
- Session analysis is opt-in and local; prompt text is reduced to signals during
  parsing and never stored or uploaded. Model-assisted reviews call only a model
  runtime on the same machine; source code and prompt text never leave it. The AI-written share is uploaded only if the
  user opts in to publishing it.
- Secrets are reported by type and location in the local CLI and in a delivered scan
  report only; their values are never printed, stored, or uploaded.
- Threat model to write before launch: forged uploads, token theft, scanner escape,
  prompt injection through scanned code, badge spoofing, and abuse of public
  endpoints.

## Phases

1. **Local CLI** (done): analyzers, the local report; no accounts.
2. **Distribution** (done): license, history audit, public repository, release
   workflow, Homebrew tap, `urfluency doctor`, and shared packages moved out of
   `internal/`.
3. **Service and web app** (done, in `urfluency-app`): Google and email sign-in,
   upload, profile with strengths, weaknesses, and focus points; public profiles,
   user badges, and the portfolio card. Read-only API tokens for portfolios are
   still to come.
4. **Safety scanner** (done): the engine and `urfluency check` here; hosted scans
   in isolated jobs, a private scan history, and safety badges in `urfluency-app`.
5. **Prompting:** session adapters for Claude Code, Codex, and Copilot Chat in VS
   Code, outcome-based grading, AI-written share, and commit-trailer detection
   (done); Copilot CLI, Cursor, and Gemini CLI next.
6. **Repository connections** (done): the GitHub App for public repositories and
   Pro's private ones; the Action with OIDC, or a link code, for private ones.
7. **Paid hosted scans** (done 2026-10-29): credit packs and Pro through Stripe,
   charged by scan time and download.
8. **Next:** dynamic scanning, more languages, and calibrating the proficiency
   model against outcomes.
9. **Career profile** (proposed 2026-11-06): local evidence and confirmation in
   the CLI, then LinkedIn drafts on Pro, then resume output from the same
   evidence. See Career profile.

## Open decisions

Decided since the first draft: the web stack (Next.js, 2026-10-27) and hosting and
scan isolation (Cloud Run jobs in a locked-down network, 2026-10-28).

- Exact score formula per category and the minimum sample for a band.
- Whether model-assisted review is offered in the hosted scanner, and its cost limits.
- Career profile:
  - whether Vertex AI's data terms (no training on prompts; abuse-monitoring
    retention) fit "sent but not kept", and whether to request
    zero data retention for the project;
  - whether three drafts a week is right, once the cost per draft is measured;
  - whether drafts can be saved on the site;
  - the resume import format;
  - DOCX output, and a direct PDF without the browser's print.
- Languages after the current sixteen, shell scripts without a `.sh` or `.bash` extension (found by their `#!` line), and F# and Visual Basic for .NET.


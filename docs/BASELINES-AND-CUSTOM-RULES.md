# Baseline Diffing and Custom YAML Policy Rules

## Baseline diffing

A baseline records the findings that already exist in a project so CI fails only
on new findings.

    remmap baseline create . -o .remmap-baseline.json
    remmap baseline diff . -o .remmap-baseline.json
    remmap baseline update . -o .remmap-baseline.json
    remmap scan . --baseline .remmap-baseline.json --fail-on high

### Fingerprints

Each finding is fingerprinted with SHA-256 over:

- the rule ID,
- the normalized relative path (POSIX separators, no leading ./),
- normalized code/snippet context (evidence, otherwise message or title, with
  whitespace collapsed), plus an optional symbol from finding metadata.

Line numbers are not part of the fingerprint, so adding blank lines or
re-indenting elsewhere in a file does not invalidate the baseline. Repeated
identical findings are tracked by occurrence count, so a second copy of an
existing finding is reported as new.

Baseline files keep the remmap-baseline-v1 schema. Each entry stores the
legacy fingerprint as well, and baselines written by earlier versions are
still read.

### Commands

| Command | Purpose | Exit codes |
|---|---|---|
| remmap baseline create <target> -o <file> | Scan and write a baseline (default .remmap-baseline.json). | 0 ok, 2 error |
| remmap baseline update <target> -o <file> | Rewrite the baseline and report new, resolved, and unchanged counts. | 0 ok, 2 error |
| remmap baseline diff <target> -o <file> [-f text\|json] [--fail-on-new] | Show new, resolved, and unchanged findings. | 0 ok, 1 new findings with --fail-on-new, 2 error |

### Scan options

- --baseline <path>: hide findings recorded in the baseline. Hidden findings do
  not count toward --fail-on.
- --include-baselined: keep baselined findings in the report, marked as
  baselined. They still do not count toward --fail-on.

Every format reports baseline counts:

- text: a "Baseline: N baselined finding(s) suppressed, M new, K resolved" line.
- json: a top-level "baseline" object; included findings carry metadata.baselined.
- sarif: runs[0].properties.baseline; included findings carry suppressions and baselineState "unchanged".
- ocsf: included findings carry unmapped.baselined. The summary line is written to stderr so JSONL stays valid.
- other formats: the summary line is written to stderr.

## Custom YAML policy rules

    remmap scan . --rules org-rules.yaml
    remmap scan . --rules rules/
    remmap rules validate rules/

--rules accepts a YAML (.yaml/.yml) or TOML rule file, or a directory of rule
files. The existing --rules-file option for .remmap-rules.toml still works.

### Schema

    version: 1
    rules:
      - id: ORG-001            # required, letters, digits, - or _
        title: Short title     # required
        severity: high         # critical | high | medium | low | info (default medium)
        category: transport    # optional, reported as the scanner name
        message: What was found
        remediation: How to fix it
        file_globs: ["*.json", "**/*.yaml"]
        exclude_globs: ["**/fixtures/**"]
        regex: 'http://'       # matched per line
        not_regex: 'localhost' # skip a line that also matches this
        contains_all: ["a", "b"]
        contains_any: ["c", "d"]
        json_path:             # dotted path; also reads YAML files
          path: app.debug
          equals: true
        yaml_key: services.*.privileged
        ignore_case: false

A rule needs at least one positive matcher: regex, json_path, yaml_key,
contains_all, or contains_any. When several are set, all of them must match.
Structured matchers accept a dotted path string, or a mapping with path plus
equals, not_equals, contains, regex, or exists. "*" matches any key or index.

Unknown fields are rejected. Regular expressions are limited to 512 characters,
backreferences are rejected, and nested or ambiguous quantifiers such as (a+)+
or (a|aa)+ are rejected to avoid catastrophic backtracking. Files larger than
2 MB and lines longer than 20,000 characters are bounded, and each rule reports
at most 100 matches per file.

### remmap rules validate

Checks schema errors, duplicate IDs (within and across files), and invalid or
unsafe regular expressions. Exit codes: 0 valid, 1 invalid, 2 path not found.

Examples are in examples/rules/.

# YaraLite

A small YARA-compatible pattern-matching engine written in pure Python
(standard library only). It parses a practical subset of the YARA rule
language and scans files for signature matches, the same way real
malware scanners classify files, but small enough to read end to end.

**Learning project.** Built to understand how signature-based detection
works under the hood. It runs offline on synthetic test data only and is
not a replacement for real YARA or an antivirus engine.

Project 9 of my #100ProjectsOfCybersecurity series. ISC2 Certified in
Cybersecurity (CC), learning in public.

## What it supports

Rule syntax (subset):

```
rule Suspicious_PowerShell_Downloader
{
    meta:
        description = "PowerShell download-and-execute pattern"
        severity = "high"
        mitre = "T1059.001"
    strings:
        $ps1 = "powershell" nocase
        $enc = "-enc" nocase
        $hex = { 4D 5A ?? [0-4] ( 01 | 02 ) }
        $re  = /[A-Za-z0-9+\/]{120,}/
    condition:
        $ps1 and 2 of ($enc, $hex, $re)
}
```

- **Text strings** with `nocase`, `wide`, `ascii`, `fullword` modifiers
- **Hex strings** with `??` and nibble (`4?`) wildcards, `[n-m]` jumps
  and `( aa | bb )` alternatives
- **Regex strings** (`/pattern/`, optional `nocase`)
- **Conditions**: `and` / `or` / `not`, parentheses, `all/any/N of them`,
  `of ($a, $b)` sets, `of ($prefix*)` wildcards, `$a at <offset>`,
  `filesize` comparisons with `KB` / `MB`
- **meta** fields: description, severity, MITRE ATT&CK technique,
  arbitrary key/value
- Per-file **0-100 risk score** from matched rule severities
- **text, JSON and SARIF** output (SARIF drops straight into GitHub
  code scanning or VS Code)

Not supported (by design, to stay small): modules (`pe`, `elf`, ...),
`import`, tags, `private`/`global` rules, string count (`#a`) and
`for` expressions, `xor` modifier.

## Usage

```
python -m yaralite scan <file-or-dir> [--rules rules/] [--format text|json|sarif] [--output report.json]
```

Exit code is 1 when anything matches, 0 when everything is clean, so it
drops into scripts and CI.

## Demo

Generate the synthetic sample set (harmless EICAR test string, made-up
scripts with example.com URLs, fake PE/ELF headers) and scan it:

```
python samples/make_samples.py samples/generated
python -m yaralite scan samples/generated --rules rules
```

Expected: 8 of 10 files flagged, the two clean files score 0. Note the
generated `eicar.com` is the industry-standard antivirus *test* file; it
is harmless, but a real AV on your machine may quarantine it.

## Demo rules

Eight teaching rules ship in `rules/`: EICAR test file, PE and ELF
header detection, a PowerShell downloader pattern, PHP webshell
indicators, Run-key/scheduled-task persistence, ransom-note phrases and
long base64 blobs. They match the synthetic samples, not real-world
malware, and each maps to a MITRE ATT&CK technique where one applies.

## Layout

```
yaralite/rule_parser.py   YARA-subset rule parser
yaralite/condition.py     condition expression parser + evaluator
yaralite/matcher.py       text / hex / regex byte matchers
yaralite/scanner.py       file walking, matching, 0-100 scoring
yaralite/report.py        text / JSON / SARIF renderers
yaralite/cli.py           command-line interface
rules/                    eight demo rules
samples/make_samples.py   synthetic sample generator
tests/                    32 unit tests
```

## Tests

```
python -m unittest discover -s tests -v
```

## How it works, in one paragraph

A rule file is parsed into string definitions and a condition
expression. Each string compiles to a matcher that returns match offsets
in a file's raw bytes: plain search for text (with case folding, UTF-16LE
widening and word-boundary checks), a backtracking matcher for hex
patterns with wildcards and jumps, and Python's `re` for regex strings.
The condition is parsed into a small AST and evaluated against the
offset sets, exactly the shape of real YARA's evaluate step, minus the
performance engineering.

## Disclaimer

Defensive security learning project. Synthetic data only, no real
malware signatures, no warranty. Use real YARA for real work.

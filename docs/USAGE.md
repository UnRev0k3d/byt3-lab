# byt3-lab usage reference

English | [العربية](USAGE.ar.md)

New here? Start with the [README](../README.md). The Arabic version of this page has more detail.

## Working on a case
Triage, written hypothesis, static analysis, dynamic analysis, indicators, detection rule, report.

- `case answer` checks an answer and explains it when it is right.
- `case hint` gives one more hint each time. `case explain` shows the solution, and that question no longer counts.
- `samples build --force` changes every answer and resets your progress.
- The network samples connect only if the machine has a `10.10.10.x` address, and only to `10.10.10.1`. Clean up after a program with its `--cleanup` option.

## Commands

| Command | Purpose |
|---|---|
| `./byt3lab` | Interactive menu |
| `./byt3lab doctor` | Checks the compilers and tools on your computer |
| `./byt3lab samples build` | Builds the training programs |
| `./byt3lab case list`, `case show ID` | Cases and score, or one case and its questions |
| `./byt3lab case answer ID QUESTION ANSWER` | Answers a question |
| `./byt3lab case hint ID QUESTION` | Next hint |
| `./byt3lab case explain ID [QUESTION]` | Shows the solution |
| `./byt3lab case report ID` | Short report template for a built-in case |
| `./byt3lab case new FILE` | Analyst report for a file of your own. Reads it only, never runs it |
| `./byt3lab case check REPORT [--file PATH]` | What is missing in that report |
| `./byt3lab rule test RULE [--case ID]` | Tests a detection rule on the lab's programs |
| `./byt3lab drill --stage 1` | Quick predict, run, compare exercises |
| `./byt3lab analyze FILE` | Runs all enabled analyzers |
| `./byt3lab plugins list`, `run TOOL` | Your own tools |
| `./byt3lab new-plugin NAME --lang LANG` | Template in python, c, cpp, rust, asm or pascal |

## Detection rules
A text file, one item per line:

```text
name: my_rule
match: all              # all, any, or a number
ascii: some text        # at least 3 bytes
wide: some text         # UTF-16LE
hex: 8b 45 ?? 33 c1     # ?? is any byte
```

The rule runs on the lab's programs only, and false positives are counted on the ordinary ones. A `.yar` file is passed to `yara` if it is installed.

## Reports for your own files
`case new` records hashes, size, type and section entropy, and creates a Markdown report in `reports/`. `case check` points out empty sections, claims without evidence, indicators that are not defanged, and a hash that does not match the file. It checks the form only, not whether you are right.

The template and the checks are in Arabic. Real samples, including the PMA and RPISEC labs, stay inside the isolated VM.

## Components

| Path | Content |
|---|---|
| `byt3lab`, `byt3lab.cmd` | Launchers for Linux and Windows |
| `core/` | The lab itself, Python standard library only |
| `samples/src/` | Source of the training programs. Contains spoilers |
| `samples/generated/` | Programs built on your computer, not in Git |
| `drills/` | Quick exercises |
| `plugins/`, `workspace/` | Your finished tools, and those in progress |
| `reports/` | Your reports, not in Git |
| `tests/` | The lab's own tests: `python3 -m unittest discover -s tests` |

Personal settings go in `byt3lab.local.json`, which Git ignores.

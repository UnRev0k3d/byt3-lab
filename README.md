# byt3-lab

English | [العربية](README.ar.md)

A malware analysis training lab for beginners. You take a program you know nothing about, find out what it does, answer questions that get harder as you go, and write your report.

The programs are written for learning and are harmless, so you practise an analyst's steps without starting on real malware.

> [!NOTE]
> The lab's menus, questions and hints are currently in Arabic. Commands, options and answers are in English.

<p align="center"><img src="docs/images/preview.png" alt="The questions of case lvl1 (the interface is in Arabic)" width="640"></p>

## Who is it for?
- You started the book *Practical Malware Analysis* (PMA) and want practice between chapters.
- You know the names of tools such as Ghidra and Wireshark, but not when to use each one.
- You follow tutorials well, then get stuck in front of the first file on your own.

Basic C and command-line knowledge helps. You need no reverse engineering experience, and you will learn to read assembly gradually.

## What will you learn?

| Exercise | The question you answer | Skill | PMA chapters |
|---|---|---|---|
| `lvl1` | What can I learn about a file before running it? | First look at a file (triage), readable text inside it (strings), undoing XOR | 1, 6 |
| `u1` to `u5` | Is this program suspicious or ordinary? What is my evidence? | The full analyst cycle on unknown programs | 1, 3, 7, 14 |
| `lvl2` | Where does the program hide its configuration? | Recognising encryption, extracting configuration | 13 |
| `lvl3` | How does it hide the functions it uses? | API hashing, following tangled code | 7, 19 |
| `lvl4` | How do I recover encrypted files? | Understanding the algorithm, writing a decryptor | 3, 13 |
| `lvl5` | Why does it behave differently under a debugger? | Anti-debugging, reading C++ | 16, 20 |

Along the way you write and test a detection rule, and a report in which every claim has evidence.

## Why might it help?
- **You do not stay stuck:** every question has at least one hint, and an explained solution if you need it.
- **A hunch is not enough:** some of the unknown programs are perfectly ordinary, so using the network or the registry proves nothing by itself.
- **You can repeat it:** `./byt3lab samples build --force` creates new keys, flags and indicators, so most memorised answers stop working. It also resets your progress.
- **You see real effects:** some programs create files, and inside a Windows virtual machine they also write to the registry or send traffic, so you can try Process Monitor, Regshot and Wireshark on something you know is safe. The traffic needs a server at `10.10.10.1` on an isolated network.
- **It grows with you:** add your own tools (Python, C, Rust and others) and run them through the lab, and use the report template on files you bring.

## Start now
On Linux (x86-64), with Python 3.10 or later, gcc, g++ and mingw-w64. On Debian or Ubuntu: `sudo apt install python3 gcc g++ mingw-w64`
```bash
git clone https://github.com/UnRev0k3d/byt3-lab
cd byt3-lab
./byt3lab samples build     # builds the training programs on your computer
./byt3lab case show lvl1    # the first task and its questions
./byt3lab case hint lvl1 key             # a hint for the question named "key"
./byt3lab case answer lvl1 key ANSWER    # your answer to it
```
Without mingw-w64 you get only the Linux versions of `lvl1` to `lvl5`, and no `u1` to `u5`. If you install it later, run `./byt3lab samples build --force`.

Or run `./byt3lab` alone to open the menu. On Windows, with Python 3.10 or later, use `.\byt3lab.cmd` instead. The lab cannot build its programs on Windows: build them on Linux, then copy the whole folder.

Suggested order: `lvl1`, then `u1` to `u5`, then `lvl2` to `lvl5`.

> [!IMPORTANT]
> Do not open `samples/src/` or `core/` before solving: the code there reveals solutions. Run the EXE files inside an isolated virtual machine. They are harmless, but this is the habit that will protect you later.

## How does it differ from other resources?
These go deeper. `byt3-lab` is a step before them, not a replacement.

| Resource | What it offers | When to move on to it |
|---|---|---|
| [PMA labs](https://github.com/mikesiko/PracticalMalwareAnalysis-Labs) | The book's files, which contain malicious code, with detailed solutions in the book | After `u1` to `u5` |
| [RPISEC Malware](https://github.com/RPISEC/Malware) | A full university course, with mostly malicious samples | Once you are comfortable with assembly |

What this lab adds: harmless programs, immediate checking, hints, answers that change between builds, and a completeness check for reports on files you bring (`case new`, then `case check`).

## What it does not cover
- The programs are readable on purpose. Real samples are often packed and hide more.
- No process injection, persistence, drivers, Office files or .NET.
- The programs are 64-bit, while most PMA samples are 32-bit.
- `case check` works only on reports made with `case new`. It tells you whether the report is complete, not whether your conclusion is right.

Finishing it means you know the tools and the steps. It does not mean you are ready for a real sample alone.

## Documentation
- [Usage reference](docs/USAGE.md): commands, detection rules, reports and components
- In Arabic: [safety and portability](docs/PORTABILITY_AND_SAFETY.md), [writing your own tool](docs/PLUGIN_SPEC.md), [design](docs/ARCHITECTURE.md), [plan](docs/PLAN.md)

## Related projects
You can answer most questions from the files alone. To run the Windows programs and watch them in a complete environment:
- [byt3-vm](https://github.com/UnRev0k3d/byt3-vm): builds the Windows analysis machine, with a guide to the whole lab.
- [byt3-control](https://github.com/UnRev0k3d/byt3-control): a Debian machine that plays the internet and records the traffic.

License: MIT.

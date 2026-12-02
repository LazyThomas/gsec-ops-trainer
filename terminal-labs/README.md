# GSEC Terminal Labs

A second, self-contained practice tool that sits beside the main trainer. It has simulated terminal labs and an original multiple-choice bank. Open `index.html` from GitHub Pages at `/terminal-labs/`, or run `python3 -m http.server` in the repo root and visit `/terminal-labs/`.

## Contents
- **26 labs.** Each runs a small simulated shell or PowerShell over randomized data (tcpdump, tshark, hashing, GPG, Snort, ndiff, Nmap output, permissions, logrotate, auditd, iptables, SSH config, cron persistence, secedit, PowerShell, icacls, containers, SIEM search, and more). "New variant" re-seeds the data.
- **382 questions** across the six SEC401 topic areas, with explanations, plus flashcards and a 50-question mock.
- Progress is stored in the browser's localStorage only.

## Notes
- All scenarios, data, and questions are original. No course books, workbooks, or exam items are included. These are study aids, not a prediction of exam results.
- The simulated shell supports a limited command subset: pipes, grep, awk, sort, uniq, wc, head, and tail. `help` in each lab lists what works.
- Not for use during the exam. GIAC allows only the permitted printed material.

## Develop
- Source is in `src/`. Run `python3 build.py` to regenerate `index.html`.
- Run `node test.cjs`. It builds each lab over 30 seeds, runs each task's walkthrough commands, and checks that the expected answer appears. Tasks marked `deduce` need the learner to read the output and are skipped.

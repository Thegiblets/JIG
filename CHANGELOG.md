# Changelog

Forward only: entries are added, never edited or removed.

## v0.0.1 (draft), 2026-12-10: marked out

### Good
- Passed Lens Review. Mark It Out record signed: portfolio, C1, build, one week to 2026-12-17, smaller first version.
- Licence set: MIT for code, CC BY 4.0 for everything else.

### Bad
- No code yet. The Cut to the Line plan comes next.

### Ugly
- Runs in the same week as syw-health-checker's last stretch.

## v0.0.2 (draft), 2026-12-10: plan drafted

### Good
- Drafted the [engineering plan](docs/engineering-plan.md): 12 requirements for JIG and 3 for jig-verify, each with a test; five phases; choices with what lost and why. Proof matched to C1.

### Bad
- Not signed yet.

### Ugly
- Five phases in seven days is tight, alongside syw-health-checker's last stretch.

## v0.1.0 (draft), 2026-12-11: phase 1, capsules

### Good
- Plan signed by James Gilbert. Built P1: canonical JSON (RFC 8785 for JIG's value types: UTF-16 key order, no floats, signed 64-bit integers, strict parsing), timestamps with offsets, Ed25519 keys, and capsules with content IDs, signatures, shape checks for all four types and trusted authors.
- 31 tests, covering R1 and R2: every refusal has its own error code. Ten capsules written by the original JIG are used as test vectors; the rebuild matches their IDs and canonical bytes exactly, so the format carries over.

### Bad
- Expressions inside rules, constraints and goals are only checked as JSON so far; the expression language comes in P2.

### Ugly
- Built in an AI-assisted session (Claude), working from the original's design documents. A short use record is due under Show Your Working at C1.

## v0.2.0 (draft), 2026-12-11: phase 2, the engine

### Good
- Condition language (R3): integers only, depth 32, errors returned as values with a path.
- Rule engine (R4), reject rollback (R5), goals (R6), no clock or randomness (R9).
- All 55 session records in the original's eight examples are reproduced byte for byte. 1,000 random rule sets finish and give the same bytes in any order, and a separate process gives the same bytes too.

### Bad
- Runs in memory only. There's no journal yet, so nothing persists (that's P3).

### Ugly
- Three of my own test expectations were wrong on the first run (where floats are refused, whether observed facts are kept, and a missing fact in a comparison). The engine matched the original each time, so the tests were fixed and the engine wasn't changed.

## v0.2.1 (draft), 2026-12-11: outside critique

### Good
- Gemini CLI critiqued P1 and P2 ([evidence](evidence/2026-12-11-gemini-critique-p2.md)). No real bugs. Three fair test gaps closed: deep evaluation, restart preemption, and shuffling mixed capsules.

### Bad
- Two inherited behaviours surprised the reviewer: truthy guards don't fire, and repeated facts mean last one wins. Both are now pinned by tests and documented.

### Ugly
- Gemini's top-ranked "crash" was wrong. Every claim has to be checked before acting on it.

## v0.3.0 (draft), 2026-12-11: phase 3, the journal

### Good
- Hash-chained, engine-signed journal (R7). Every row of the original's tamper table is tested and reported at the right entry: edited, re-hashed, re-signed, re-chained up to an approval, deleted, inserted, reordered, capsule edited or deleted, torn tail, non-canonical line.
- Replay re-runs every cycle and matches byte for byte (R8). All 8 of the original's journals verify and replay.
- Authority tied to position (R10): moved approvals, self-granted authors, forged signatures, replayed observations and untrusted capsules are all refused. The last author can't be removed.
- Anchors catch truncation and a fully re-signed forgery.
- Gemini CLI critique ([evidence](evidence/2026-12-11-gemini-critique-p3.md)): 4 fixes, including untrusted capsules reaching the store and two error codes that didn't match the original.

### Bad
- Smaller first version: no OS file lock (a second writer is refused by a size check instead) and no `repair` command (a torn tail is reported, not fixed).

### Ugly
- Three tests used the wrong seq numbers on the first run. The code was right; the tests were fixed.

## v0.4.0 (draft), 2026-12-11: phase 4, command line and tour

### Good
- `python -m jig` with init, new (5 templates), add, retire, observe, state, explain, log, verify, replay and anchor, each tested end to end (R11). Errors give a code and a place, and exit 1.
- Private keys stay in `<home>/keys/` (0600 files, 0700 folder) and are never printed. The test runs every command, including signing ones, and searches all output and files for the key bytes (R12).
- `demo/tour.py` runs from a fresh clone, with `--no-pause` for CI.
- Gemini CLI critique ([evidence](evidence/2026-12-11-gemini-critique-p4.md)) found a real bug: `jig retire ""` retired the only active capsule. Fixed along with 11 smaller points.

### Bad
- Keys aren't encrypted, and there's no `--json` output or web app. Both are out of scope for the first version.

### Ugly
- The empty-prefix retire bug got past my own tests and was only caught by the outside review.

## v0.5.0 (draft), 2026-12-11: phase 5, jig-verify and CI

### Good
- [jig-verify](https://github.com/Thegiblets/jig-verify) rebuilt in its own repo: one file, no JIG code (V1). It catches all 25 kinds of tampering at the same entry as JIG (V2), and passes the original's 8 journals and a new one (V3).
- `tools/make_tamper_set.py` builds the shared tamper set, and `tests/test_tamper_set.py` checks JIG against it.
- CI on Windows, macOS and Linux with Python 3.11 and 3.13. It runs the tests and the tour, and fails if the tamper set no longer matches jig-verify's byte for byte.
- Gemini CLI critique ([evidence](evidence/2026-12-11-gemini-critique-p5.md)): six places where jig-verify and JIG disagreed, all fixed, with three new tamper cases.

### Bad
- jig-verify doesn't check capsule bodies, so a malformed capsule that a trusted author signed passes there but not in JIG. This is documented in its README.
- CI hasn't run yet: neither repo is on GitHub.

### Ugly
- Both phases built in one day, well inside the 2026-12-17 stop point, but the user test and sign-off are still to come.

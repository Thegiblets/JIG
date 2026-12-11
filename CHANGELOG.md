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

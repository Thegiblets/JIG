# Engineering plan: JIG

Cut to the Line v0.3, section 8. Signed 2026-12-11.

| Field | Entry |
| --- | --- |
| Project and version | JIG, rebuilt. First version v1.0.0, with jig-verify v1.0.0 alongside. |
| Mark It Out type and class | Portfolio, C1. Verdict build, signed 2026-12-10. Stop point 2026-12-17. See the [project record](project-record.md). |
| **What:** requirements, each with a test | See [Requirements](#requirements) below: 12 for JIG, 3 for jig-verify. |
| What it won't do | Decide whether a reported fact is true. Be tamper-proof: it's tamper-evident, and only an anchor held elsewhere catches a rebuilt history. Use decimals. Loop. Use AI. In this version: no web app, lint, encrypted key files, "for any" rules, plain-text conditions or crash repair. |
| **How:** phases, smallest working version first | See [Phases](#phases) below: five phases, about a day and a half each. |
| **Why that way:** options rejected and why | See [Choices](#choices) below. |
| **Tools:** what's used and why | Python 3.11+, standard library first. `cryptography` for Ed25519 signatures, the only dependency. Tests with the standard library's `unittest`. Git and GitHub with a Good / Bad / Ugly changelog. |
| Anything off the standard bench, and why | `cryptography`: Python's standard library has no Ed25519. It earns its place (E5) because signing is the core of JIG. Way out: PyNaCl offers the same algorithm. |
| What could fail, and what happens then | A decision isn't reproducible: replay fails, caught by R8 and R9. A tampered journal passes: caught by R7's tamper tests and by jig-verify. A capsule authorises itself: caught by R10. |
| Security: misuse, keys and data | Private keys live only in the JIG folder, never in a repo, never printed (R12). The journal records facts people report, so it may hold personal data: the README will say so. Demo keys are marked as demo keys everywhere. |
| Test results | None yet. |
| User test: who tried it, and what happened | Not yet. Planned: James Gilbert runs the tour from a fresh clone, then one peer does the same without help. |
| Not tested, and known limits | Android (Termux) until it's run there. Entries cut off the end, or a whole history rebuilt and re-signed, can't be detected without an anchor: by design, and stated. |
| Aftercare: watch, back up, maintain, retire | **Watch:** CI runs the tests on Windows, macOS and Linux on every push; jig-verify checks the demo journals. **Back up:** code on GitHub; a JIG folder's journal is the user's to back up, and the README says so. **Maintain:** rerun tests when Python or `cryptography` updates. **Retire:** archive the repo; journals stay verifiable with jig-verify. |
| Signed by and date | James Gilbert, 2026-12-11, for the plan as written. Given in an AI-assisted session and recorded by the assistant at his instruction. Test results and the user test need their own sign-off. |

## Requirements

Proof at C1: every requirement has a test that could fail it. The original JIG's example journals are used as test data where the format matches.

| ID | JIG must | Because | Proved by |
| --- | --- | --- | --- |
| R1 | Give each capsule an ID that's the SHA-256 of its canonical JSON (RFC 8785 for its value types) | A capsule's ID is its content; anything else could be quietly edited | Known vectors from the original JIG match; changing one character changes the ID |
| R2 | Refuse a capsule with a bad signature or from an untrusted author | Nothing authorises itself | Forged, unsigned and untrusted capsules are each refused with a distinct error |
| R3 | Evaluate conditions in a small language with no loops and integers only | Every condition must finish, with no rounding errors | Floats are refused; every operator tested; deep nesting still finishes |
| R4 | Fire rules highest priority first, each at most once per cycle, restarting from the top after each firing | A set of rules can never loop, and priority always wins | Chaining works; a counter adds once per observation; 1,000 random rule sets all finish |
| R5 | Undo a whole observation when a `reject` constraint breaks, and still record the attempt | Mistakes are stopped, not half-applied | The 9000 ml typo is refused, state is unchanged, the journal holds the rejection |
| R6 | Report each goal as open, done, missed or error | People need to know where they stand | One fixture per status |
| R7 | Keep a hash-chained, engine-signed journal, one canonical line per entry, and report each kind of tampering at the entry where it happens | The record is the evidence | One test per row of the original's tamper table: edited, re-hashed, re-signed, deleted, inserted, reordered, capsule edited |
| R8 | Replay every cycle from its inputs and match the journal byte for byte | Audit is replay | Replay passes on clean journals and catches an entry re-signed with the engine key |
| R9 | Decide without reading the clock or anything else outside its inputs | Same inputs, same result, anywhere | Same journal bytes across separate processes and shuffled input order |
| R10 | Require a trusted author's signature, tied to its place in the journal, for every admit, retire and author change | The engine records decisions but can't grant itself authority | An approval copied to another place is refused; the last author can't be removed |
| R11 | Offer `init`, `new` (from templates), `add`, `retire`, `observe`, `state`, `explain`, `log`, `verify`, `replay` and `anchor` | A peer must be able to use it without help | Each command run end to end in a temporary folder; the tour runs with `--no-pause` |
| R12 | Never write a private key outside the JIG folder or print it | Keys are the trust | Run every command and search all output and the working folder for key bytes |

| ID | jig-verify must | Because | Proved by |
| --- | --- | --- | --- |
| V1 | Share no code with JIG | A bug in JIG mustn't be able to hide itself | A static test: no `jig` imports, and no file in common |
| V2 | Catch every tampering R7 catches, at the same entry | It's the independent check | The same tamper set, run through jig-verify |
| V3 | Pass clean journals from the new JIG and the original JIG | Format continuity | The demo journals and the original's samples pass |

## Phases

Each phase ends with something that runs (E2) and joins to the last (E3). Don't start one while the last is failing.

| Phase | Builds | Requirements | Shows |
| --- | --- | --- | --- |
| **P1** | Canonical JSON, capsules, IDs, signing, trusted authors | R1, R2 | Make, sign and check a capsule |
| **P2** | Expression language, rule engine, interpreter, constraints, goals | R3–R6, R9 | Run the hydration example in memory |
| **P3** | Journal, verify, replay, anchors, authority events | R7, R8, R10 | A journal on disk that verifies and replays |
| **P4** | Command line and the tour as `demo/` | R11, R12 | The five-minute tour from a fresh clone |
| **P5** | jig-verify, rebuilt in its own repo; CI on three systems | V1–V3 | jig-verify passes JIG's journals and catches the tamper set |

## Choices

Each choice has a loser (E4).

| Choice | Chosen | Rejected, and why |
| --- | --- | --- |
| How to rebuild | Write it fresh, using the original's design documents and data as the reference | **Copy the original code across:** Lens Review asks for a rebuild, and copying would bring 19 versions of decisions along unexamined |
| Journal format | Keep the original's format (`jig: 1`) | **A new format:** it would lose the original's journals as free test data, and break V3 |
| First version | Engine, journal and command line | **Web app first:** it needs everything else to work before it shows anything (E2) |
| Tests | `unittest` from the standard library | **pytest**, as the original used: another dependency for no gain at C1 |
| Proof | Every requirement tested, as C1 needs | **A fault-injection runner** like syw-health-checker's: that's C2-level proof. Tamper tests are part of R7 already. |
